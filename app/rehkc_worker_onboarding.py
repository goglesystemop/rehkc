"""OS-aware guided Worker connection & sealed enrollment dialog for AnkaRe Development GUI.

Eliminates hand-written enrollment JSON for preinstalled Workers while preserving:
- Strict SshLabTransport pin/registry semantics (rea.lab-profile/1 + rea.lab-ssh-client/1,/2).
- Explicit SSH host-key fingerprint verification (zero silent TOFU).
- Strict separation between Proxmox API auth and in-guest OS SSH auth.
- Honest guidance when Worker software is absent (no surprise background admin installs).
- Private 0o600 files with zero plaintext secrets persisted.
"""
from pathlib import Path

from PyQt5.QtCore import QThread, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from rea_lab_hypervisor import redact_secrets
from rea_lab_onboarding import (
    create_sealed_https_enrollment,
    create_sealed_ssh_enrollment,
    enrollments_dir,
    lookup_known_host_keys,
    probe_existing_linux_worker_over_ssh,
    probe_existing_worker_over_ssh,
    record_verified_host_key,
    scan_ssh_host_keys,
    validate_ssh_target,
    worker_setup_guidance,
)
from rea_lab_os_context import format_guest_os_summary
from rea_lab_selection import ProfileCatalog

_active_threads = set()


class _HostKeyScanWorker(QThread):
    completed = pyqtSignal(int, bool, object, str)

    def __init__(self, seq, *, mode, host, port, ssh_alias):
        super().__init__()
        self.seq = seq
        self.mode = mode
        self.host = host
        self.port = port
        self.ssh_alias = ssh_alias

    def run(self):
        try:
            keys = scan_ssh_host_keys(
                mode=self.mode, host=self.host, port=self.port, ssh_alias=self.ssh_alias,
            )
            self.completed.emit(self.seq, True, keys, '')
        except Exception as exc:
            self.completed.emit(self.seq, False, None, redact_secrets(str(exc)))


class _WorkerDiscoverThread(QThread):
    completed = pyqtSignal(int, bool, object, str)

    def __init__(self, seq, kwargs, *, os_family='windows'):
        super().__init__()
        self.seq = seq
        self.kwargs = dict(kwargs)
        self.os_family = os_family

    def run(self):
        try:
            if self.os_family == 'linux':
                result = probe_existing_linux_worker_over_ssh(**self.kwargs)
            else:
                result = probe_existing_worker_over_ssh(**self.kwargs)
            self.completed.emit(self.seq, True, result, '')
        except Exception as exc:
            self.completed.emit(self.seq, False, None, redact_secrets(str(exc)))


class _CreateEnrollmentThread(QThread):
    completed = pyqtSignal(int, bool, object, str)

    def __init__(self, seq, kind, kwargs):
        super().__init__()
        self.seq = seq
        self.kind = kind
        self.kwargs = dict(kwargs)

    def run(self):
        try:
            if self.kind == 'https':
                res = create_sealed_https_enrollment(**self.kwargs)
            else:
                res = create_sealed_ssh_enrollment(**self.kwargs)
            self.completed.emit(self.seq, True, res, '')
        except Exception as exc:
            self.completed.emit(self.seq, False, None, redact_secrets(str(exc)))


class WorkerOnboardingDialog(QDialog):
    """Guided OS-aware Worker connection & authenticated sealed enrollment wizard."""

    def __init__(
        self,
        parent=None,
        *,
        catalog=None,
        suggested_label='',
        provider_reference=None,
    ):
        super().__init__(parent)
        self.setWindowTitle('Rehberli LAB Worker Bağlantı Sihirbazı (Mühürlü Enrollment)')
        self.resize(780, 720)
        self.catalog = ProfileCatalog() if catalog is None else catalog
        self.provider_reference = provider_reference
        self.created_enrollment = None
        self.last_discovery = None
        self._closed = False
        self._req_seq = 0
        self._scan_seq = 0
        self._busy_op = None
        self._inflight = None

        outer = QVBoxLayout(self)
        intro = QLabel(
            'Bu sihirbaz önceden kurulmuş bir AnkaRe LAB Worker’ı doğrulanmış SSH host-key pini ve '
            'canlı kimlik doğrulamasıyla keşfedip 0600 izinli mühürlü enrollment JSON dosyalarını otomatik oluşturur. '
            'Proxmox API kimlik doğrulaması ile konuk içi OS SSH erişimi birbirinden ayrıdır; sessiz TOFU veya '
            'gizli arka plan kurulumu YAPILMAZ.'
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

        # --- Section 1: Identity & OS Type ---
        id_group = QGroupBox('1. LAB Kimliği ve Bağlantı Türü')
        id_form = QFormLayout(id_group)
        self.id_form = id_form

        self.label_edit = QLineEdit(suggested_label)
        self.label_edit.setMaxLength(100)
        self.label_edit.setPlaceholderText('Ör. Windows 10 LAB VM116 veya Windows 11 Analiz VM')
        id_form.addRow('LAB görünen adı', self.label_edit)

        self.os_channel_combo = QComboBox()
        self.os_channel_combo.addItem('Windows Konuk (Pinli SSH + AnkaRe Windows Worker)', 'windows_ssh')
        self.os_channel_combo.addItem('Linux Konuk (Pinli SSH + POSIX OS/Araç Keşfi · AnkaRe Linux Worker)', 'linux_ssh')
        self.os_channel_combo.addItem('Doğrudan HTTPS Worker (TLS + token dosya yolu)', 'https_worker')
        id_form.addRow('Konuk OS / Kanal', self.os_channel_combo)

        layout.addWidget(id_group)

        # --- Section 2A: Windows SSH Connection ---
        self.ssh_group = QGroupBox('2. Konuk OS SSH Bağlantısı ve Host-Key Doğrulaması (Sessiz TOFU Yok)')
        ssh_form = QFormLayout(self.ssh_group)
        self.ssh_form = ssh_form

        self.ssh_mode_combo = QComboBox()
        self.ssh_mode_combo.addItem('Doğrudan IP / Sunucu Adı (endpoint)', 'endpoint')
        self.ssh_mode_combo.addItem('Mevcut ~/.ssh/config takma adı (alias)', 'alias')
        ssh_form.addRow('SSH erişim türü', self.ssh_mode_combo)

        self.host_edit = QLineEdit()
        self.host_edit.setPlaceholderText('Ör. 192.168.1.104')
        ssh_form.addRow('Konuk IP / Sunucu', self.host_edit)

        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(22)
        ssh_form.addRow('SSH Port', self.port_spin)

        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText('Ör. rea-lab')
        ssh_form.addRow('SSH Kullanıcı adı', self.user_edit)

        self.alias_edit = QLineEdit()
        self.alias_edit.setPlaceholderText('~/.ssh/config içindeki Host adı')
        ssh_form.addRow('SSH Alias', self.alias_edit)

        key_row = QHBoxLayout()
        self.identity_file_edit = QLineEdit()
        self.identity_file_edit.setPlaceholderText('Ör. ~/.ssh/rea_win10_ida (yalnızca yol referansı; anahtar gömülmez)')
        self.identity_browse_btn = QPushButton('Anahtar seç…')
        key_row.addWidget(self.identity_file_edit, 1)
        key_row.addWidget(self.identity_browse_btn)
        self.identity_row_w = QWidget()
        self.identity_row_w.setLayout(key_row)
        ssh_form.addRow('SSH özel anahtar yolu', self.identity_row_w)

        default_kh = str(Path.home() / '.ssh' / 'known_hosts')
        kh_row = QHBoxLayout()
        self.known_hosts_edit = QLineEdit(default_kh)
        self.known_hosts_browse_btn = QPushButton('Seç…')
        kh_row.addWidget(self.known_hosts_edit, 1)
        kh_row.addWidget(self.known_hosts_browse_btn)
        self.kh_row_w = QWidget()
        self.kh_row_w.setLayout(kh_row)
        ssh_form.addRow('known_hosts dosyası', self.kh_row_w)

        fp_row = QHBoxLayout()
        self.host_key_fp_edit = QLineEdit()
        self.host_key_fp_edit.setPlaceholderText('SHA256:... (known_hosts’tan okuyun veya inceleyip onaylayın)')
        self.lookup_kh_btn = QPushButton('known_hosts’tan oku')
        self.scan_key_btn = QPushButton('Host key incele (giriş yapmaz)')
        fp_row.addWidget(self.host_key_fp_edit, 1)
        fp_row.addWidget(self.lookup_kh_btn)
        fp_row.addWidget(self.scan_key_btn)
        self.fp_row_w = QWidget()
        self.fp_row_w.setLayout(fp_row)
        ssh_form.addRow('SSH Host Key SHA-256', self.fp_row_w)

        self.launcher_combo = QComboBox()
        self.launcher_combo.addItem('powershell.exe (Windows PowerShell)', 'powershell.exe')
        self.launcher_combo.addItem('pwsh.exe (PowerShell 7)', 'pwsh.exe')
        ssh_form.addRow('Windows kabuk başlatıcı', self.launcher_combo)

        disc_row = QHBoxLayout()
        self.discover_button = QPushButton('Konuk OS ve kurulu Worker’ı keşfet (salt-okunur)')
        disc_row.addWidget(self.discover_button)
        disc_row.addStretch(1)
        ssh_form.addRow('', disc_row)

        self.candidate_combo = QComboBox()
        self.candidate_combo.addItem('— Önce salt-okunur Worker keşfini çalıştırın —', None)
        ssh_form.addRow('Bulunan Worker', self.candidate_combo)

        layout.addWidget(self.ssh_group)

        # --- Section 2B: HTTPS Worker ---
        self.https_group = QGroupBox('2. Doğrudan HTTPS Worker Bağlantısı (Yalnızca Dosya Referansı)')
        https_form = QFormLayout(self.https_group)
        self.https_endpoint_edit = QLineEdit()
        self.https_endpoint_edit.setPlaceholderText('https://192.168.1.104:8443/rpc')
        https_form.addRow('HTTPS URL', self.https_endpoint_edit)
        self.https_client_id_edit = QLineEdit('operator')
        https_form.addRow('Client ID', self.https_client_id_edit)
        self.https_worker_id_edit = QLineEdit()
        self.https_worker_id_edit.setPlaceholderText('32 hex karakter expected_worker_id')
        https_form.addRow('Beklenen Worker ID', self.https_worker_id_edit)
        tf_row = QHBoxLayout()
        self.https_token_file_edit = QLineEdit()
        self.https_token_file_edit.setPlaceholderText('Mevcut 0600 token dosyası yolu (metin kaydedilmez)')
        self.https_token_browse = QPushButton('Seç…')
        tf_row.addWidget(self.https_token_file_edit, 1)
        tf_row.addWidget(self.https_token_browse)
        tf_w = QWidget()
        tf_w.setLayout(tf_row)
        https_form.addRow('Token dosya yolu', tf_w)
        ca_row = QHBoxLayout()
        self.https_ca_file_edit = QLineEdit()
        self.https_ca_file_edit.setPlaceholderText('İsteğe bağlı CA PEM dosya yolu')
        self.https_ca_browse = QPushButton('Seç…')
        ca_row.addWidget(self.https_ca_file_edit, 1)
        ca_row.addWidget(self.https_ca_browse)
        ca_w = QWidget()
        ca_w.setLayout(ca_row)
        https_form.addRow('CA PEM dosyası', ca_w)
        layout.addWidget(self.https_group)

        # --- Section 3: Status, OS Identity & Honest Setup Guidance ---
        status_group = QGroupBox('3. Konuk OS Kimliği, Keşif Sonucu ve Worker Kurulum Sınırları')
        status_layout = QVBoxLayout(status_group)
        self.status_label = QLabel('Bağlantı bilgileri girilip SSH host key doğrulandıktan sonra keşif yapın.')
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.PlainText)
        status_layout.addWidget(self.status_label)

        self.details_text = QPlainTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setMinimumHeight(140)
        status_layout.addWidget(self.details_text)
        layout.addWidget(status_group)

        # --- Footer ---
        footer = QHBoxLayout()
        self.create_button = QPushButton('Doğrulanmış mühürlü Enrollment oluştur ve kaydet')
        self.close_button = QPushButton('Kapat')
        footer.addWidget(self.create_button)
        footer.addStretch(1)
        footer.addWidget(self.close_button)
        outer.addLayout(footer)

        # Signals
        self.os_channel_combo.currentIndexChanged.connect(self._on_channel_changed)
        self.ssh_mode_combo.currentIndexChanged.connect(self._on_ssh_mode_changed)
        self.host_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.port_spin.valueChanged.connect(self._invalidate_ssh_inputs)
        self.user_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.alias_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.identity_file_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.known_hosts_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.host_key_fp_edit.textChanged.connect(self._invalidate_ssh_inputs)
        self.launcher_combo.currentIndexChanged.connect(self._invalidate_ssh_inputs)
        self.identity_browse_btn.clicked.connect(self._browse_identity_file)
        self.known_hosts_browse_btn.clicked.connect(self._browse_known_hosts)
        self.https_token_browse.clicked.connect(self._browse_https_token)
        self.https_ca_browse.clicked.connect(self._browse_https_ca)
        self.lookup_kh_btn.clicked.connect(self.lookup_from_known_hosts)
        self.scan_key_btn.clicked.connect(self.scan_host_key)
        self.discover_button.clicked.connect(self.discover_worker)
        self.candidate_combo.currentIndexChanged.connect(self._update_buttons)
        self.https_endpoint_edit.textChanged.connect(self._update_buttons)
        self.https_worker_id_edit.textChanged.connect(self._update_buttons)
        self.https_token_file_edit.textChanged.connect(self._update_buttons)
        self.create_button.clicked.connect(self.create_enrollment)
        self.close_button.clicked.connect(self.reject)

        self._on_channel_changed()
        self._on_ssh_mode_changed()
        self._update_buttons()

    def _set_row_visible(self, form, widget, visible):
        widget.setVisible(visible)
        lbl = form.labelForField(widget)
        if lbl is not None:
            lbl.setVisible(visible)

    def _invalidate_discovery_only(self):
        self._req_seq += 1
        if self._busy_op in ('discover', 'create'):
            self._busy_op = None
        self.last_discovery = None
        self.candidate_combo.blockSignals(True)
        self.candidate_combo.clear()
        self.candidate_combo.addItem('— Önce salt-okunur keşif yapın —', None)
        self.candidate_combo.blockSignals(False)
        self._update_buttons()

    def _invalidate_ssh_inputs(self, *_args):
        self._scan_seq += 1
        self._req_seq += 1
        self._busy_op = None
        self.last_discovery = None
        self.candidate_combo.blockSignals(True)
        self.candidate_combo.clear()
        self.candidate_combo.addItem('— Önce salt-okunur keşif yapın —', None)
        self.candidate_combo.blockSignals(False)
        self._update_buttons()

    def _on_channel_changed(self):
        self._scan_seq += 1
        self._req_seq += 1
        self._busy_op = None
        self.last_discovery = None
        ch = self.os_channel_combo.currentData()
        is_ssh = ch in ('windows_ssh', 'linux_ssh')
        self.ssh_group.setVisible(is_ssh)
        self.https_group.setVisible(ch == 'https_worker')
        self.launcher_combo.blockSignals(True)
        self.launcher_combo.clear()
        if ch == 'linux_ssh':
            self.launcher_combo.addItem('/bin/sh (POSIX Linux · PowerShell kapalı)', '/bin/sh')
            self.launcher_combo.addItem('/usr/bin/python3 (POSIX Python3)', '/usr/bin/python3')
        else:
            self.launcher_combo.addItem('powershell.exe (Windows PowerShell)', 'powershell.exe')
            self.launcher_combo.addItem('pwsh.exe (PowerShell 7)', 'pwsh.exe')
        self.launcher_combo.blockSignals(False)
        if ch == 'linux_ssh':
            self.status_label.setText(
                'Linux konuk SSH bilgilerini ve doğrulanmış host key parmak izini girin '
                '(SSH erişimi tek başına AnkaRe Worker yerine geçmez — Worker yoksa fail-closed engellenir).'
            )
            self.details_text.setPlainText(worker_setup_guidance(target_os_family='linux'))
        elif ch == 'https_worker':
            self.status_label.setText('Doğrudan HTTPS Worker uç noktası ve 0600 token dosya yolunu girin.')
            self.details_text.clear()
        else:
            self.status_label.setText('Windows konuk SSH bilgilerini ve doğrulanmış host key parmak izini girin.')
        self._update_buttons()

    def _on_ssh_mode_changed(self):
        is_ep = self.ssh_mode_combo.currentData() == 'endpoint'
        self._set_row_visible(self.ssh_form, self.host_edit, is_ep)
        self._set_row_visible(self.ssh_form, self.port_spin, is_ep)
        self._set_row_visible(self.ssh_form, self.user_edit, is_ep)
        self._set_row_visible(self.ssh_form, self.alias_edit, not is_ep)
        self._invalidate_ssh_inputs()

    def _browse_identity_file(self):
        path, _ = QFileDialog.getOpenFileName(self, 'SSH özel anahtar dosyası', str(Path.home() / '.ssh'))
        if path:
            self.identity_file_edit.setText(path)

    def _browse_known_hosts(self):
        path, _ = QFileDialog.getOpenFileName(self, 'known_hosts dosyası', str(Path.home() / '.ssh'))
        if path:
            self.known_hosts_edit.setText(path)

    def _browse_https_token(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Worker token dosyası (0600)')
        if path:
            self.https_token_file_edit.setText(path)

    def _browse_https_ca(self):
        path, _ = QFileDialog.getOpenFileName(self, 'CA PEM dosyası', '', 'PEM (*.pem *.crt);;Tüm dosyalar (*)')
        if path:
            self.https_ca_file_edit.setText(path)

    def _start_thread(self, thread):
        self._inflight = thread
        _active_threads.add(thread)
        thread.finished.connect(lambda w=thread: _active_threads.discard(w))
        thread.start()

    def lookup_from_known_hosts(self):
        try:
            mode = self.ssh_mode_combo.currentData()
            kh = self.known_hosts_edit.text().strip()
            if not kh:
                raise ValueError('known_hosts dosya yolu gerekli')
            keys = lookup_known_host_keys(
                mode=mode,
                host=self.host_edit.text().strip(),
                port=self.port_spin.value(),
                ssh_alias=self.alias_edit.text().strip(),
                known_hosts_file=kh,
            )
            if not keys:
                self.status_label.setText(
                    'known_hosts içinde eşleşen SSH host key bulunamadı. '
                    '"Host key incele (giriş yapmaz)" ile inceleyip açıkça onaylayabilirsiniz.'
                )
                return
            chosen = keys[0]
            self.host_key_fp_edit.blockSignals(True)
            self.host_key_fp_edit.setText(chosen['fingerprint_sha256'])
            self.host_key_fp_edit.blockSignals(False)
            self._invalidate_discovery_only()
            self.status_label.setText(
                f"known_hosts kaydı doğrulandı: {chosen['key_type']} · {chosen['fingerprint_sha256']}"
            )
        except Exception as exc:
            self.status_label.setText('known_hosts okunamadı: ' + redact_secrets(str(exc))[:240])

    def scan_host_key(self):
        if self._closed:
            return
        mode = self.ssh_mode_combo.currentData()
        host = self.host_edit.text().strip()
        port = self.port_spin.value()
        alias = self.alias_edit.text().strip()
        try:
            # Validate target strictly before spawning ssh-keyscan / ssh -G
            validate_ssh_target(
                mode=mode,
                host=host,
                port=port,
                user=self.user_edit.text().strip() or 'operator',
                ssh_alias=alias,
            )
        except ValueError as exc:
            self.status_label.setText(str(exc))
            return
        self._scan_seq += 1
        seq = self._scan_seq
        self._busy_op = 'scan'
        self._update_buttons()
        self.status_label.setText('SSH sunucu host anahtarı inceleniyor (oturum açılmaz, sessiz TOFU yok)…')
        worker = _HostKeyScanWorker(seq, mode=mode, host=host, port=port, ssh_alias=alias)
        worker.completed.connect(self._on_scan_completed)
        self._start_thread(worker)

    def _on_scan_completed(self, seq, ok, keys, error_text):
        if self._closed or seq != self._scan_seq:
            return
        if self._busy_op == 'scan':
            self._busy_op = None
        self._update_buttons()
        if not ok or not keys:
            self.status_label.setText('SSH host key alınamadı: ' + (error_text or 'bilinmeyen hata'))
            return
        chosen = keys[0]
        summary = (
            f"Gözlenen SSH host anahtarı (henüz güvenilmedi / kaydedilmedi):\n"
            f"Hedef: {chosen['host_lookup']}\n"
            f"Algoritma: {chosen['key_type']}\n"
            f"SHA-256 Parmak İzi: {chosen['fingerprint_sha256']}"
        )
        choice = QMessageBox.question(
            self,
            'SSH Host Key Parmak İzini Doğrula',
            summary + '\n\nBu SSH host anahtarının kendi LAB VM’inize ait olduğunu doğrulayıp '
                      'özel (0600) known_hosts dosyasına sabitlemek istiyor musunuz?',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if choice == QMessageBox.Yes:
            try:
                priv_kh = enrollments_dir(self.catalog.directory.parent) / 'known_hosts'
                saved = record_verified_host_key(
                    priv_kh,
                    host_lookup=chosen['host_lookup'],
                    key_type=chosen['key_type'],
                    key_base64=chosen['key_base64'],
                    expected_fingerprint=chosen['fingerprint_sha256'],
                )
                self.known_hosts_edit.blockSignals(True)
                self.host_key_fp_edit.blockSignals(True)
                self.known_hosts_edit.setText(saved['known_hosts_file'])
                self.host_key_fp_edit.setText(saved['fingerprint_sha256'])
                self.known_hosts_edit.blockSignals(False)
                self.host_key_fp_edit.blockSignals(False)
                self._invalidate_discovery_only()
                self.status_label.setText(
                    f"SSH host key açık onayla sabitlendi (0600): {saved['fingerprint_sha256']}"
                )
            except Exception as exc:
                self.status_label.setText('Host key kaydedilemedi: ' + redact_secrets(str(exc))[:240])
        else:
            self.status_label.setText('SSH host key onaylanmadı; bağlantı yapılmadı.')

    def _collect_ssh_kwargs(self):
        return dict(
            mode=self.ssh_mode_combo.currentData(),
            host=self.host_edit.text().strip(),
            port=self.port_spin.value(),
            user=self.user_edit.text().strip(),
            ssh_alias=self.alias_edit.text().strip(),
            identity_file=self.identity_file_edit.text().strip(),
            known_hosts_file=self.known_hosts_edit.text().strip(),
            host_key_sha256=self.host_key_fp_edit.text().strip(),
            launcher=self.launcher_combo.currentData(),
        )

    def discover_worker(self):
        ch = self.os_channel_combo.currentData()
        if self._closed or ch not in ('windows_ssh', 'linux_ssh'):
            return
        os_fam = 'linux' if ch == 'linux_ssh' else 'windows'
        try:
            kwargs = self._collect_ssh_kwargs()
            t = validate_ssh_target(**kwargs, os_family=os_fam)
            if 'known_hosts_file' not in t or 'host_key_sha256' not in t:
                raise ValueError('Önce doğrulanmış known_hosts ve SSH host key SHA-256 pini belirleyin')
        except Exception as exc:
            self.status_label.setText('Keşif başlatılamadı: ' + redact_secrets(str(exc))[:240])
            return
        self._req_seq += 1
        seq = self._req_seq
        self._busy_op = 'discover'
        self.last_discovery = None
        self.candidate_combo.clear()
        self.candidate_combo.addItem('— Keşfediliyor… —', None)
        self._update_buttons()
        if os_fam == 'linux':
            self.status_label.setText('Pinli SSH üzerinden Linux OS, POSIX araçları ve AnkaRe Linux Worker keşfediliyor (salt-okunur)…')
        else:
            self.status_label.setText('Pinli SSH üzerinden konuk Windows sürümü ve mevcut AnkaRe Worker keşfediliyor…')
        worker = _WorkerDiscoverThread(seq, kwargs, os_family=os_fam)
        worker.completed.connect(self._on_discover_completed)
        self._start_thread(worker)

    def _on_discover_completed(self, seq, ok, result, error_text):
        if self._closed or seq != self._req_seq:
            return
        if self._busy_op == 'discover':
            self._busy_op = None
        self.candidate_combo.clear()
        if not ok or not isinstance(result, dict):
            self.candidate_combo.addItem('— Keşif başarısız —', None)
            self.status_label.setText('Worker keşfi başarısız: ' + (error_text or 'bilinmeyen hata'))
            self.details_text.setPlainText(error_text or 'Bilinmeyen hata')
            self._update_buttons()
            return

        self.last_discovery = result
        host_os = result.get('host_os') or {}
        if result.get('os_family') == 'linux':
            os_line = (
                f"{host_os.get('distro', 'Linux')} · çekirdek {host_os.get('kernel', 'unknown')} · "
                f"{host_os.get('architecture', 'unknown')}"
            )
            lines = [
                f"Gözlenen Konuk OS (SSH salt-okunur; Worker DEĞİL): {os_line}",
                f"Kaynak: {result.get('evidence_source', 'ssh_readonly_probe_no_worker')} · "
                f"Konak: {host_os.get('host_name', 'unknown')} · Hesap: {host_os.get('account', 'unknown')}",
                '',
            ]
            lt = result.get('lab_tools')
            if isinstance(lt, dict) and lt.get('supported'):
                from rea_lab_associations import evaluate_unauthenticated_linux_inventory
                prev = evaluate_unauthenticated_linux_inventory(lt, linux_os_probe=result.get('guest_os_probe'))
                lines.extend(prev.get('summary_lines') or ())
                lines.append('Mevcut araçlar: ' + (', '.join(lt.get('available') or ()) or '(yok)'))
                lines.append('Eksik araçlar: ' + (', '.join(lt.get('unavailable') or ()) or '(yok)'))
                lines.append('')
        else:
            cls = host_os.get('classification') or {}
            os_line = (
                f"{cls.get('product_family', 'Windows')} {cls.get('edition', '')}".strip()
                + f" · {cls.get('version_display', 'unknown')} · {host_os.get('architecture', 'unknown')}"
            )
            lines = [
                f"Doğrulanmış Konuk OS: {os_line}",
                f"Konak: {host_os.get('host_name', 'unknown')} · Hesap: {host_os.get('account', 'unknown')}",
                '',
            ]

        candidates = result.get('candidates') or []
        ready_count = 0
        for cand in candidates:
            wid = (cand.get('expected_worker_id') or '?')[:12]
            schema = cand.get('schema') or 'desteklenmeyen'
            state_txt = 'HAZIR' if cand.get('can_enroll') else ('HAZIR DEĞİL' if cand.get('root') else 'HATA')
            if cand.get('can_enroll'):
                ready_count += 1
            self.candidate_combo.addItem(
                f"{cand.get('root')} [{schema} · Worker {wid}… · {state_txt}]",
                cand if cand.get('can_enroll') else None,
            )
            lines.append(
                f"Worker adayı: {cand.get('root')} · şema={schema} · hazır={cand.get('ready')} "
                f"· worker_id={cand.get('expected_worker_id')} · machine_id={cand.get('expected_machine_id')}"
            )
            if cand.get('error'):
                lines.append('  Not: ' + str(cand['error']))

        if not candidates:
            self.candidate_combo.addItem('— Bu konukta kurulu AnkaRe Worker bulunamadı —', None)
        lines.append('')
        lines.append(result.get('guidance') or '')
        self.details_text.setPlainText('\n'.join(lines))

        if ready_count > 0:
            # Select the first ready candidate automatically
            for idx in range(self.candidate_combo.count()):
                if self.candidate_combo.itemData(idx) is not None:
                    self.candidate_combo.setCurrentIndex(idx)
                    break
            self.status_label.setText(
                f"Konuk doğrulandı ({os_line}) · {ready_count} hazır Worker bulundu. Mühürlü enrollment oluşturabilirsiniz."
            )
        elif candidates:
            self.status_label.setText(
                f"Konuk doğrulandı ({os_line}) · Worker bulundu ancak hazır değil (servis/pipe çevrimdışı)."
            )
        else:
            self.status_label.setText(
                f"Konuk doğrulandı ({os_line}) · Kurulu AnkaRe Worker bulunamadı (kurulum sınırları aşağıda)."
            )
        self._update_buttons()

    def create_enrollment(self):
        if self._closed:
            return
        ch = self.os_channel_combo.currentData()
        label = self.label_edit.text().strip()
        if not label:
            self.status_label.setText('Önce LAB için bir görünen ad girin.')
            return
        if ch == 'windows_ssh':
            cand = self.candidate_combo.currentData()
            if not isinstance(cand, dict) or not self.last_discovery:
                self.status_label.setText('Önce salt-okunur keşif yapıp hazır bir Worker adayı seçin.')
                return
            kwargs = dict(
                label=label,
                transport=self.last_discovery['transport'],
                candidate=cand,
                catalog=self.catalog,
                provider_reference=self.provider_reference,
                verify_live=True,
            )
            kind = 'ssh'
        elif ch == 'https_worker':
            kwargs = dict(
                label=label,
                endpoint=self.https_endpoint_edit.text().strip(),
                client_id=self.https_client_id_edit.text().strip(),
                token_file=self.https_token_file_edit.text().strip(),
                expected_worker_id=self.https_worker_id_edit.text().strip(),
                ca_file=self.https_ca_file_edit.text().strip() or None,
                catalog=self.catalog,
                verify_live=True,
            )
            kind = 'https'
        else:
            self.status_label.setText('Bu konuk OS için Worker enrollment oluşturulamaz (fail-closed).')
            return

        self._req_seq += 1
        seq = self._req_seq
        self._busy_op = 'create'
        self._update_buttons()
        self.status_label.setText('0600 mühürlü enrollment oluşturuluyor, SshLabTransport ve canlı inspect ile doğrulanıyor…')
        worker = _CreateEnrollmentThread(seq, kind, kwargs)
        worker.completed.connect(self._on_create_completed)
        self._start_thread(worker)

    def _on_create_completed(self, seq, ok, result, error_text):
        if self._closed or seq != self._req_seq:
            return
        if self._busy_op == 'create':
            self._busy_op = None
        if not ok or not isinstance(result, dict):
            self.status_label.setText('Mühürlü enrollment oluşturulamadı: ' + (error_text or 'bilinmeyen hata'))
            self._update_buttons()
            return
        self.created_enrollment = result
        gos = result.get('guest_os_context')
        os_desc = f' ({format_guest_os_summary(gos)})' if isinstance(gos, dict) else ''
        self.status_label.setText('Mühürlü enrollment doğrulandı ve ProfileCatalog’a kaydedildi' + os_desc)
        self.accept()

    def _update_buttons(self):
        ch = self.os_channel_combo.currentData()
        busy = self._busy_op is not None
        is_ssh = ch in ('windows_ssh', 'linux_ssh')
        self.scan_key_btn.setEnabled(is_ssh and self._busy_op != 'scan')
        self.discover_button.setEnabled(is_ssh and self._busy_op not in ('discover', 'create'))
        if ch == 'windows_ssh':
            can_create = (not busy) and isinstance(self.candidate_combo.currentData(), dict) and self.last_discovery is not None
        elif ch == 'linux_ssh':
            # Linux SSH discovery without an active authenticated Linux Worker MUST stay disabled (fail-closed).
            cand = self.candidate_combo.currentData()
            can_create = (not busy) and isinstance(cand, dict) and bool(cand.get('can_enroll')) and self.last_discovery is not None
        elif ch == 'https_worker':
            can_create = (not busy) and bool(
                self.https_endpoint_edit.text().strip()
                and self.https_worker_id_edit.text().strip()
                and self.https_token_file_edit.text().strip()
            )
        else:
            can_create = False
        self.create_button.setEnabled(can_create)

    def done(self, result):
        self._closed = True
        self._scan_seq += 1
        self._req_seq += 1
        self._busy_op = None
        self._inflight = None
        super().done(result)
