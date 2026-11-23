"""Development UI for saved LAB enrollments, Proxmox VE VM associations, and authenticated inventory."""
import json
from pathlib import Path
import sys

from PyQt5.QtCore import QProcess, QTimer, Qt
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from rea_lab_associations import (
    HypervisorAssociationStore,
    evaluate_lab_tool_reuse,
    verify_worker_matches_association,
)
from rea_lab_os_context import format_guest_os_summary
from rea_lab_selection import ProfileCatalog
from rea_privilege_grants import (
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    PrivilegeDenied,
    TrustedLabPolicyStore,
    assert_not_protected_lab_vm,
)


class LabDialog(QDialog):
    def __init__(self, parent=None, catalog=None, *, choose=False, associations=None, trust_store=None):
        super().__init__(parent)
        self.setWindowTitle('LAB bağlantıları')
        self.resize(720, 520)
        self.catalog = ProfileCatalog() if catalog is None else catalog
        if associations is not None:
            self.associations = associations
        else:
            self.associations = HypervisorAssociationStore(self.catalog.directory.parent / 'lab-associations')
        if trust_store is not None:
            self.trust_store = trust_store
        else:
            self.trust_store = TrustedLabPolicyStore(self.catalog.directory.parent / 'lab-trust')
        self._programmatic_trust = False
        self.binding = self.checked = None
        self.hypervisor_context = None
        self.guest_os_context = None
        self.ida_path = None
        self.ida = None
        self.lab_tools = None
        self.lab_tool_policy = None
        self.x64dbg_gui = None
        self._closed = False
        self._probe_seq = 0
        self._active_probe_seq = None
        self._timed_out = False
        self.probe = QProcess(self)
        self.probe.finished.connect(self._finished)
        self.probe.errorOccurred.connect(self._failed)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._expired)
        layout = QVBoxLayout(self)
        self.profiles = QComboBox()
        self.profiles.currentIndexChanged.connect(self._reset)
        layout.addWidget(self.profiles)
        self.hypervisor_status = QLabel('Hypervisor: bağımsız Worker enrollment (Proxmox ilişkisi yok)')
        self.hypervisor_status.setTextFormat(Qt.PlainText)
        self.hypervisor_status.setWordWrap(True)
        layout.addWidget(self.hypervisor_status)
        self.status = QLabel()
        self.status.setTextFormat(Qt.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.ida_status = QLabel('IDA · profil seçilmedi')
        self.ida_status.setTextFormat(Qt.PlainText)
        self.ida_status.setWordWrap(True)
        layout.addWidget(self.ida_status)
        self.inventory = QPlainTextEdit(readOnly=True)
        layout.addWidget(self.inventory)

        trust_row = QHBoxLayout()
        self.trust_lab_checkbox = QCheckBox(
            "Bu LAB'a kalıcı tam konuk yetkisi ver (tüm roller + Yardımcı Mühendis)"
        )
        self.trust_lab_checkbox.setObjectName('trusted_lab_full_guest_checkbox')
        self.trust_lab_checkbox.setChecked(False)
        self.trust_lab_checkbox.setEnabled(False)
        self.trust_lab_checkbox.toggled.connect(self._on_trust_checkbox_toggled)
        self.revoke_trust_button = QPushButton('Bu LAB güvenini kaldır')
        self.revoke_trust_button.setObjectName('trusted_lab_revoke_button')
        self.revoke_trust_button.setEnabled(False)
        self.revoke_trust_button.clicked.connect(self._revoke_selected_lab_trust)
        trust_row.addWidget(self.trust_lab_checkbox, 1)
        trust_row.addWidget(self.revoke_trust_button)
        layout.addLayout(trust_row)
        self.trust_status_label = QLabel('Kalıcı LAB güveni: KAPALI (varsayılan · her LAB ayrı doğrulanır)')
        self.trust_status_label.setObjectName('trusted_lab_status_label')
        self.trust_status_label.setTextFormat(Qt.PlainText)
        self.trust_status_label.setWordWrap(True)
        layout.addWidget(self.trust_status_label)

        proxmox_row = QHBoxLayout()
        self.proxmox_add_button = QPushButton('Proxmox VE ekle…')
        self.proxmox_manage_button = QPushButton('Proxmox düzenle / yenile…')
        self.worker_onboard_button = QPushButton('Yeni Worker bağla (Sihirbaz)…')
        self.proxmox_add_button.clicked.connect(self._open_proxmox_add)
        self.proxmox_manage_button.clicked.connect(self._open_proxmox_manage)
        self.worker_onboard_button.clicked.connect(self._open_worker_onboarding)
        proxmox_row.addWidget(self.proxmox_add_button)
        proxmox_row.addWidget(self.proxmox_manage_button)
        proxmox_row.addWidget(self.worker_onboard_button)
        proxmox_row.addStretch(1)
        layout.addLayout(proxmox_row)

        buttons = QHBoxLayout()
        self.add_button = QPushButton('Enrollment ekle…')
        self.test_button = QPushButton('Bağlantıyı test et')
        self.ida_button = QPushButton('IDA profili seç…')
        self.use_button = QPushButton('Bu LAB’ı seç')
        close = QPushButton('Kapat')
        self.add_button.clicked.connect(self._add)
        self.test_button.clicked.connect(self.test)
        self.ida_button.clicked.connect(self._choose_ida)
        self.use_button.clicked.connect(self._use)
        close.clicked.connect(self.reject)
        for button in (self.add_button, self.ida_button, self.test_button, self.use_button, close):
            buttons.addWidget(button)
        self.use_button.setVisible(choose)
        layout.addLayout(buttons)
        self._reload()

    def _reload(self, selected=None, selected_association_id=None):
        self.profiles.blockSignals(True)
        try:
            self.profiles.clear()
            catalog_entries = self.catalog.entries()
            assoc_entries = self.associations.entries()
            assoc_by_sha = {}
            for assoc in assoc_entries:
                w = assoc.get('worker')
                if w is not None:
                    assoc_by_sha.setdefault(w['enrollment_sha256'], []).append(assoc)
            seen_assoc_ids = set()

            for entry in catalog_entries:
                linked = assoc_by_sha.get(entry['sha256']) or []
                if linked:
                    for assoc in linked:
                        seen_assoc_ids.add(assoc['id'])
                        vm = assoc['vm']
                        item_data = dict(entry, association=assoc)
                        text = f"{assoc['label']} [Proxmox {vm['node']}/{vm['vmid']} · Worker bağlı]"
                        self.profiles.addItem(text, item_data)
                        if ((selected_association_id and assoc['id'] == selected_association_id)
                                or (selected and entry['sha256'] == selected)):
                            self.profiles.setCurrentIndex(self.profiles.count() - 1)
                else:
                    self.profiles.addItem(entry['label'], entry)
                    if selected and entry['sha256'] == selected:
                        self.profiles.setCurrentIndex(self.profiles.count() - 1)

            for assoc in assoc_entries:
                if assoc['id'] in seen_assoc_ids:
                    continue
                vm = assoc['vm']
                w = assoc.get('worker')
                if w is not None:
                    item_data = {
                        'schema': 'rea.lab-selection/1',
                        'profile': w['enrollment_profile'],
                        'label': assoc['label'],
                        'sha256': w['enrollment_sha256'],
                        'association': assoc,
                    }
                    text = f"{assoc['label']} [Proxmox {vm['node']}/{vm['vmid']} · Worker bağlı]"
                else:
                    item_data = {
                        'schema': 'rea.lab-hypervisor-only/1',
                        'profile': None,
                        'label': assoc['label'],
                        'sha256': None,
                        'association': assoc,
                    }
                    text = f"{assoc['label']} [Proxmox {vm['node']}/{vm['vmid']} · Worker kayıtlı değil]"
                self.profiles.addItem(text, item_data)
                if ((selected_association_id and assoc['id'] == selected_association_id)
                        or (selected and w is not None and w['enrollment_sha256'] == selected)):
                    self.profiles.setCurrentIndex(self.profiles.count() - 1)
        except (OSError, ValueError, RuntimeError):
            self._reset()
            self.status.setText('Yerel LAB kayıtları okunamadı.')
            return
        finally:
            self.profiles.blockSignals(False)
        self._reset()

    @staticmethod
    def _hypervisor_summary(assoc):
        vm = assoc['vm']
        tls = assoc['tls']
        tls_desc = 'SHA-256 pin' if tls['mode'] == 'pinned_sha256' else 'Sistem CA'
        worker_desc = (
            f"Worker enrollment bağlı (LAB {assoc['worker']['lab_id'][:12]}…)"
            if assoc.get('worker') is not None
            else 'Worker kayıtlı değil (manuel kurulum gerekli)'
        )
        return (
            f"Proxmox VE ({assoc['endpoint']} · TLS: {tls_desc} · Token: {assoc['token_id']}) · "
            f"VM: {vm['node']}/{vm['vmid']} ({vm['last_observed_name']}) · "
            f"Proxmox API: DOĞRULANMADI (salt-okunur VM.Audit token oturumda girilmedi) · {worker_desc}"
        )

    def _reset(self, *, _from_test=False):
        if not _from_test:
            self._probe_seq += 1
            self._active_probe_seq = None
            if self.probe.state() != QProcess.NotRunning:
                self.timer.stop()
                self.probe.kill()
        self._timed_out = False
        self.binding = self.checked = None
        self.hypervisor_context = None
        self.guest_os_context = None
        self.ida = None
        self.lab_tools = None
        self.lab_tool_policy = None
        self.x64dbg_gui = None
        self.inventory.clear()
        self.use_button.setEnabled(False)
        selected = self.profiles.currentData()
        assoc = selected.get('association') if isinstance(selected, dict) else None
        has_worker = isinstance(selected, dict) and bool(selected.get('profile')) and bool(selected.get('sha256'))
        self.proxmox_manage_button.setEnabled(assoc is not None)
        self.test_button.setEnabled(has_worker)
        if assoc is not None:
            self.hypervisor_status.setText(self._hypervisor_summary(assoc))
            if not has_worker:
                vm = assoc['vm']
                self.status.setText(
                    'Worker kayıtlı değil · Görev için ENGELLİ (Proxmox API veya QGA/SSH tek başına AnkaRe Worker değildir).'
                )
                self.inventory.setPlainText('\n'.join((
                    f"Proxmox VM: {vm['node']}/{vm['vmid']} ({vm['last_observed_name']})",
                    'Worker durumu: KAYITLI DEĞİL (kimliği doğrulanmış AnkaRe Worker yok)',
                    'OS kanıt kaynağı: DOĞRULANMADI (Proxmox API/QGA/SSH tek başına Worker kimliği yerine geçmez)',
                    'Görev kullanılabilirliği: ENGELLİ (analiz çalıştırılamaz; "Bu LAB’ı seç" kapalı)',
                    'Not: Mevcut Worker bağlantısı için "Proxmox düzenle / yenile…" veya "Yeni Worker bağla (Sihirbaz)…" kullanın.',
                )))
            else:
                self.status.setText('Worker bağlantısı sınanmadı.')
        else:
            self.hypervisor_status.setText(
                'Hypervisor: bağımsız Worker enrollment (Proxmox ilişkisi yok)'
                if selected is not None
                else 'Hypervisor: Proxmox VE ekleyin veya mevcut Worker enrollment JSON seçin.'
            )
            self.status.setText('Bağlantı sınanmadı.' if selected else 'Mevcut bir Worker enrollment JSON dosyası ekleyin.')
        self.ida_status.setText('IDA · profil sınanmadı' if self.ida_path else 'IDA · profil seçilmedi')
        self._refresh_trust_controls()

    def _selected_enrollment_info(self):
        selected = self.profiles.currentData()
        if not isinstance(selected, dict):
            return None, None, None, None
        assoc = selected.get('association') if isinstance(selected.get('association'), dict) else None
        vmid = (assoc.get('vm') or {}).get('vmid') if isinstance(assoc, dict) else None
        hv_hint = (
            {
                'node': (assoc.get('vm') or {}).get('node', ''),
                'vmid': vmid,
                'name': (assoc.get('vm') or {}).get('last_observed_name', ''),
            }
            if isinstance(assoc, dict) else None
        )
        return selected, selected.get('sha256'), vmid, hv_hint

    def _refresh_trust_controls(self):
        selected, sha, vmid, hv_hint = self._selected_enrollment_info()
        live_caps = None
        lab_id = None
        if isinstance(self.binding, dict) and self.checked == selected:
            w = self.binding.get('worker') if isinstance(self.binding.get('worker'), dict) else None
            lab_id = self.binding.get('lab_id')
            if isinstance(w, dict):
                live_caps = {**w, 'inventory': {'os': w.get('os', '')}}
        st = self.trust_store.inspect_status(
            enrollment_sha256=sha,
            enrollment_path=(selected.get('profile') if isinstance(selected, dict) else None),
            lab_id=lab_id,
            live_capabilities=live_caps,
            vmid=vmid,
            proxmox_vm_hint=hv_hint,
        )
        is_trusted = bool(st.get('trusted'))
        can_trust = False
        deny_reason = None
        if isinstance(self.binding, dict) and self.checked == selected and isinstance(live_caps, dict):
            gos = self.guest_os_context if isinstance(self.guest_os_context, dict) else {}
            gp = live_caps.get('guest_privilege') if isinstance(live_caps.get('guest_privilege'), dict) else None
            if not (gos.get('trusted') is True and gos.get('family') in ('windows', 'linux')):
                deny_reason = 'doğrulanmış Windows veya Linux konuk OS gerekli'
            elif not (
                isinstance(gp, dict)
                and gp.get('production_backend') is True
                and gp.get('authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                and gp.get('disposable_guest_confirmed') is True
            ):
                deny_reason = 'yalnız onaylı tek kullanımlık (disposable_lab_full_guest) Worker güvenilebilir'
            else:
                try:
                    assert_not_protected_lab_vm(
                        vmid=vmid,
                        labels=(selected.get('label', ''), selected.get('profile', '')),
                        proxmox_vm_hint=hv_hint,
                    )
                    can_trust = True
                except PrivilegeDenied as exc:
                    deny_reason = str(exc)

        self._programmatic_trust = True
        try:
            self.trust_lab_checkbox.setChecked(is_trusted)
            self.trust_lab_checkbox.setEnabled(is_trusted or can_trust)
        finally:
            self._programmatic_trust = False
        self.revoke_trust_button.setEnabled(is_trusted)
        if is_trusted:
            rec = st.get('record') or {}
            self.trust_status_label.setText(
                f"Güvenilen Tam-Yetkili LAB (yalnız bu konuk · id={str(rec.get('trust_id', ''))[:12]}… · "
                f"os={rec.get('guest_os_family', '?')} · tüm roller + Yardımcı Mühendis · görev başına onay sorulmaz)"
            )
        elif deny_reason:
            self.trust_status_label.setText(f'Kalıcı LAB güveni ENGELLİ: {deny_reason}')
        elif st.get('reason') == 'trusted_lab_revoked':
            self.trust_status_label.setText('Kalıcı LAB güveni: İPTAL EDİLDİ (varsayılan KAPALI — yeniden etkinleştirmek için bağlantıyı test edin)')
        elif st.get('reason') not in ('untrusted_lab', 'no_enrollment_sha256'):
            self.trust_status_label.setText(f"Kalıcı LAB güveni GEÇERSİZ ({st.get('reason')}): {st.get('error', 'kimlik değişmiş')}")
        else:
            self.trust_status_label.setText(
                'Kalıcı LAB güveni: KAPALI (varsayılan · etkinleştirmek için önce "Bağlantıyı test et" ile doğrulayın)'
            )

    def _on_trust_checkbox_toggled(self, checked: bool):
        if self._programmatic_trust:
            return
        if not checked:
            self._revoke_selected_lab_trust()
            return
        selected, sha, vmid, hv_hint = self._selected_enrollment_info()
        if not isinstance(self.binding, dict) or self.checked != selected or not sha:
            self._programmatic_trust = True
            try:
                self.trust_lab_checkbox.setChecked(False)
            finally:
                self._programmatic_trust = False
            self.trust_status_label.setText('Önce "Bağlantıyı test et" ile canlı Worker kimliğini doğrulayın.')
            return
        gos = self.guest_os_context if isinstance(self.guest_os_context, dict) else {}
        fam = gos.get('family') or ''
        try:
            self.trust_store.trust_lab(
                enrollment_path=selected.get('profile'),
                enrollment_sha256=sha,
                lab_id=self.binding['lab_id'],
                worker_identity=self.binding['worker'],
                guest_os_family=fam,
                actor='operator',
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                vmid=vmid,
                proxmox_vm_hint=hv_hint,
                display_label=selected.get('label', ''),
            )
        except Exception as exc:
            self._programmatic_trust = True
            try:
                self.trust_lab_checkbox.setChecked(False)
            finally:
                self._programmatic_trust = False
            self.trust_status_label.setText(f'Kalıcı LAB güveni reddedildi: {exc}')
            return
        self._refresh_trust_controls()

    def _revoke_selected_lab_trust(self):
        _selected, sha, _vmid, _hv_hint = self._selected_enrollment_info()
        if sha:
            try:
                self.trust_store.revoke_lab(sha, reason='operator_gui_lab_dialog_revoked', actor='operator')
            except Exception as exc:
                self.trust_status_label.setText(f'LAB güveni kaldırılamadı: {exc}')
                return
        self._refresh_trust_controls()

    def _choose_ida(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Kalıcı LAB IDA profili', '', 'JSON (*.json)')
        if path:
            self.ida_path = path
            self._reset()

    def _add(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Mevcut Worker enrollment', '', 'JSON (*.json)')
        if not path:
            return
        label, ok = QInputDialog.getText(self, 'LAB ekle', 'Görünen ad')
        if not ok:
            return
        try:
            entry = self.catalog.add(path, label)
            self._reload(entry['sha256'])
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            self.status.setText('Enrollment eklenemedi. Dosyanın yerel erişimini, kimlik pinlerini ve kayıt durumunu kontrol edin.')

    def _open_proxmox_add(self):
        from rehkc_proxmox_wizard import ProxmoxWizardDialog
        wizard = ProxmoxWizardDialog(self, catalog=self.catalog, associations=self.associations)
        if wizard.exec_():
            if wizard.saved_association is not None:
                self._reload(selected_association_id=wizard.saved_association['id'])
            else:
                self._reload()

    def _open_proxmox_manage(self):
        selected = self.profiles.currentData()
        assoc = selected.get('association') if isinstance(selected, dict) else None
        if assoc is None:
            return
        from rehkc_proxmox_wizard import ProxmoxWizardDialog
        wizard = ProxmoxWizardDialog(
            self,
            catalog=self.catalog,
            associations=self.associations,
            existing_association=assoc,
        )
        if wizard.exec_():
            if wizard.saved_association is not None:
                self._reload(selected_association_id=wizard.saved_association['id'])
            else:
                self._reload()

    def _open_worker_onboarding(self):
        from rehkc_worker_onboarding import WorkerOnboardingDialog
        dlg = WorkerOnboardingDialog(self, catalog=self.catalog)
        if dlg.exec_() and dlg.created_enrollment is not None:
            entry = dlg.created_enrollment['catalog_entry']
            self._reload(selected=entry['sha256'])

    def _busy(self, busy):
        self.profiles.setEnabled(not busy)
        self.add_button.setEnabled(not busy)
        self.proxmox_add_button.setEnabled(not busy)
        self.worker_onboard_button.setEnabled(not busy)
        selected = self.profiles.currentData()
        assoc = selected.get('association') if isinstance(selected, dict) else None
        has_worker = isinstance(selected, dict) and bool(selected.get('profile')) and bool(selected.get('sha256'))
        self.proxmox_manage_button.setEnabled(not busy and assoc is not None)
        self.ida_button.setEnabled(not busy)
        self.test_button.setEnabled(not busy and has_worker)

    def test(self):
        entry = self.profiles.currentData()
        if self.probe.state() != QProcess.NotRunning or not isinstance(entry, dict):
            return
        if not entry.get('profile') or not entry.get('sha256'):
            self.status.setText('Worker kayıtlı değil · Önce bu VM için doğrulanmış Worker enrollment bağlayın.')
            return
        self._reset(_from_test=True)
        self._probe_seq += 1
        self._active_probe_seq = self._probe_seq
        self._timed_out = False
        self._busy(True)
        self.status.setText('Enrollment ve Worker kimliği doğrulanıyor…')
        args = ['-E', '-s', '-B', str(Path(__file__).with_name('rea_lab_selection.py')), entry['profile'], entry['sha256']]
        if self.ida_path:
            args += ['--ida-profile', self.ida_path]
        self.probe.start(sys.executable, args)
        self.timer.start(35000)

    def _failed(self, error):
        if self._closed or (self._active_probe_seq is not None and self._active_probe_seq != self._probe_seq):
            return
        if error == QProcess.FailedToStart:
            self.timer.stop()
            self._busy(False)
            self.status.setText('Bağlantı denetimi başlatılamadı.')

    def _expired(self):
        if self._closed:
            return
        self._timed_out = True
        self.probe.kill()

    def _finished(self, code, exit_status):
        self.timer.stop()
        if self._closed or (self._active_probe_seq is not None and self._active_probe_seq != self._probe_seq):
            return
        timed_out = self._timed_out
        self._timed_out = False
        self._busy(False)
        raw = bytes(self.probe.readAllStandardOutput())
        error = bytes(self.probe.readAllStandardError()).decode('utf-8', 'replace').strip()
        try:
            if timed_out:
                raise TimeoutError('Worker doğrulama zaman aşımına uğradı')
            if code or exit_status != QProcess.NormalExit or len(raw) > 262144:
                raise ValueError('Probe did not complete')
            reply = json.loads(raw)
            self.checked = self.profiles.currentData()
            if not isinstance(self.checked, dict) or reply['enrollment_sha256'] != self.checked.get('sha256'):
                raise ValueError('Probe selection changed')
            assoc = self.checked.get('association')
            if assoc is not None:
                verify_worker_matches_association(assoc, reply, guest_os_context=reply.get('guest_os_context'))
            worker = reply['worker']
            lt = reply.get('lab_tools') if isinstance(reply.get('lab_tools'), dict) else None
            self.lab_tools = lt
            self.lab_tool_policy = evaluate_lab_tool_reuse(
                lt,
                worker_identity=worker,
                os_probe=reply.get('guest_os_probe'),
                guest_os_context=reply.get('guest_os_context'),
                lab_id=reply.get('lab_id'),
                machine_id=worker.get('machine_id'),
                x64dbg_gui_report=reply.get('x64dbg_gui'),
                ida_report=reply.get('ida'),
                association=assoc,
            )
            self.guest_os_context = self.lab_tool_policy.get('guest_os')
            gos = self.guest_os_context if isinstance(self.guest_os_context, dict) else {}
            os_summary = (
                format_guest_os_summary(gos)
                if gos
                else f"{worker['os']} / {worker['architecture']}"
            )
            os_trusted = gos.get('trusted') is True
            os_family = gos.get('family', 'unknown')
            can_use_for_tasks = (
                reply['ready'] is True
                and os_trusted
                and os_family in ('windows', 'linux')
            )
            if not reply.get('ready'):
                usability_line = 'Görev kullanılabilirliği: KULLANILAMAZ (Worker hazır değil)'
            elif not os_trusted or os_family not in ('windows', 'linux'):
                usability_line = f'Görev kullanılabilirliği: ENGELLİ (desteklenmeyen/doğrulanmamış konuk OS: {os_summary})'
            elif os_family == 'linux':
                usability_line = (
                    'Görev kullanılabilirliği: KULLANILABİLİR '
                    '(doğrulanmış Linux LAB Worker · sınırlı POSIX statik analiz hazır · canlı debugger yetki kapılı)'
                )
            else:
                usability_line = 'Görev kullanılabilirliği: KULLANILABİLİR (doğrulanmış Windows LAB Worker)'
            inv_lines = [
                'LAB: ' + reply['lab_id'],
                f"Konuk OS (Worker doğrulandı): {os_summary} · Kaynak: {gos.get('source', 'unknown')} ({gos.get('os_detail_source', 'unknown')})",
                f"Worker: {worker['worker_id']} · Makine: {worker['machine_id']} · Durum: {'HAZIR' if reply.get('ready') else 'HAZIR DEĞİL'}",
                usability_line,
            ]
            if gos.get('probe_receipt_sha256'):
                inv_lines.append('OS Prob Makbuzu SHA-256: ' + str(gos['probe_receipt_sha256']))
            if assoc is not None:
                vm = assoc['vm']
                inv_lines.append(
                    f"Proxmox VM ilişkisi: {assoc['endpoint']} · {vm['node']}/{vm['vmid']} ({vm['last_observed_name']}) "
                    '· Proxmox API: DOĞRULANMADI (oturumda token yok; veri doğrulanmış Worker’dan okundu)'
                )
            for warn in self.lab_tool_policy.get('verification_warnings') or ():
                if warn not in inv_lines:
                    inv_lines.append(warn)
            inv_lines.extend(('Kayıtlı işlemler:', *worker['operations']))
            self.inventory.setPlainText('\n'.join(inv_lines))
            if can_use_for_tasks:
                self.status.setText(f'Çevrimiçi · Worker hazır · Görev için kullanılabilir ({os_summary})')
                self.binding = {key: reply[key] for key in ('lab_id', 'enrollment_sha256', 'worker')}
                if assoc is not None:
                    vm = assoc['vm']
                    self.hypervisor_context = {
                        'provider': assoc['provider'],
                        'association_id': assoc['id'],
                        'label': assoc['label'],
                        'endpoint': assoc['endpoint'],
                        'node': vm['node'],
                        'vmid': vm['vmid'],
                        'vm_name': vm['last_observed_name'],
                        'association': assoc,
                    }
                self.use_button.setEnabled(True)
            elif reply['ready'] is True:
                self.status.setText(f'Worker çevrimiçi ancak görev için ENGELLİ ({os_summary})')
                self.binding = None
                self.use_button.setEnabled(False)
            else:
                self.status.setText(f'Bağlantı doğrulandı · Worker hazır değil ({os_summary})')
                self.binding = None
                self.use_button.setEnabled(False)
            if self.lab_tool_policy.get('supported') and lt is not None and lt.get('supported'):
                avail = ', '.join(lt.get('available') or ()) or '(yok)'
                unavail = ', '.join(lt.get('unavailable') or ()) or '(yok)'
                if os_family == 'linux':
                    self.inventory.appendPlainText('\n'.join((
                        '',
                        '--- Seçili Linux LAB Araçları (POSIX salt-okunur keşif · Windows PowerShell kapalı) ---',
                        'Konak: ' + str(lt.get('host_name', '')) + ' · Hesap: ' + str(lt.get('account', '')),
                        'Kullanılabilir araçlar: ' + avail,
                        'Eksik (kurulu değil — Kurulum gerekiyor): ' + unavail,
                        'Linux adaptör yetenekleri: sınırlı salt-okunur statik analiz (file, readelf, objdump, strings, rabin2/rz-bin, yara).',
                        'Sınır: Hedef ikili çalıştırılmaz; gdb/lldb/strace/ltrace ayrı açık yetki olmadan kapalıdır.',
                        '',
                        *self.lab_tool_policy['summary_lines'],
                    )))
                else:
                    self.inventory.appendPlainText('\n'.join((
                        '',
                        '--- Seçili LAB Araçları (salt-okunur keşif; LAB geniş ile etkinleşir) ---',
                        'Konak: ' + str(lt.get('host_name', '')) + ' · Hesap: ' + str(lt.get('account', ''))
                        + ' · PowerShell: ' + str(lt.get('powershell_version', '')),
                        'Kullanılabilir araçlar: ' + avail,
                        'Eksik (kurulu değil — Kurulum gerekiyor): ' + unavail,
                        'LAB geniş yetenekleri: PowerShell/CMD terminal, dosya sistemi (list/stat/read/hash/write/copy/move/remove), araç keşif/çalıştırma.',
                        'Sınır: Kubuntu yerel makine izoledir; Windows terminal/araç çalıştırma OS sandbox garantisi vermez.',
                        '',
                        *self.lab_tool_policy['summary_lines'],
                    )))
            elif self.lab_tool_policy.get('stopped_reason'):
                self.inventory.appendPlainText('\n' + '\n'.join(self.lab_tool_policy['summary_lines']))
            elif lt is not None and (lt.get('error') or lt.get('reason')):
                self.inventory.appendPlainText('\n--- LAB araç keşfi: ' + str(lt.get('error') or lt.get('reason')) + ' ---')
            if isinstance(reply.get('x64dbg_gui'), dict):
                self.x64dbg_gui = reply['x64dbg_gui']
                xg = self.x64dbg_gui
                if xg.get('supported'):
                    sess = xg.get('session') or {}
                    gui_meta = xg.get('x64dbg_gui') or {}
                    hl_meta = xg.get('x64dbg_headless') or {}
                    pm_meta = xg.get('procmon_discovery') or {}
                    owned = [s for s in (xg.get('owned_sessions') or ()) if s.get('alive')]
                    owned_desc = ', '.join(
                        f"PID {s.get('debugger_pid')} ({s.get('session_id_token')})" for s in owned
                    ) or 'yok'
                    state_label = 'HAZIR (Session 1 aktif/açık)' if xg.get('gui_ready') else (
                        'ENGELLİ (' + ', '.join(xg.get('blocked_reasons') or ('hazır değil',)) + ')'
                    )
                    gui_path_line = (
                        f"Seçili x64dbg GUI: {gui_meta.get('path')} · SHA-256: {gui_meta.get('sha256') or 'bilinmiyor'} (mevcut kurulum kullanılır)"
                        if gui_meta.get('path') else
                        f"x64dbg GUI: {'mevcut' if gui_meta.get('available') else 'yok'}"
                    )
                    hl_path_line = (
                        f"Seçili x64dbg Headless (W5-A/B öncelikli): {hl_meta.get('path')} · SHA-256: {hl_meta.get('sha256') or 'bilinmiyor'}"
                        if hl_meta.get('path') else
                        f"Headless (W5-A/B): {'mevcut (öncelikli)' if hl_meta.get('available') else 'yok'}"
                    )
                    self.inventory.appendPlainText('\n'.join((
                        '',
                        '--- İnteraktif x64dbg GUI (Session 1 · User-SID DACL Named Pipe) ---',
                        f"Durum: {state_label}",
                        f"Oturum: Session {sess.get('active_console_session_id', '?')} ({sess.get('session_state', '?')}) · SID: {sess.get('user_sid', '?')}",
                        gui_path_line,
                        hl_path_line,
                        f"Aktif sahipli GUI oturumu: {owned_desc}"
                        + (' · UYARI: harici x64dbg penceresi açık (otomatik devralma kapalı)' if xg.get('user_interaction_conflict') else ''),
                        f"Procmon (ikincil keşif): {'mevcut (otomasyon kapalı)' if pm_meta.get('available') else 'yok'}",
                        'Yetenekler: salt-okunur keşif (x64dbg_gui_discover) ayrı izin; oturum/breakpoint/step/register/memory/disassembly yalnız LAB geniş AÇIK + Session 1 hazır iken.',
                    )))
                elif xg.get('error') or xg.get('reason'):
                    self.inventory.appendPlainText('\n--- İnteraktif x64dbg GUI keşfi: ' + str(xg.get('error') or xg.get('reason')) + ' ---')
            if 'ida' in reply:
                ida_reply = reply['ida']
                state = ida_reply.get('state')
                targets = ida_reply['targets']
                version = str((ida_reply.get('server') or {}).get('version', ''))
                open_dbs = ida_reply.get('open_databases') or []
                can_open_isolated = any(t.get('isolated_copy') for t in targets.values())
                if state == 'ready':
                    self.ida = ida_reply['profile']
                    ready_count = sum(1 for t in targets.values() if t.get('open') and t.get('verified'))
                    self.ida_status.setText('IDA hazır · MCP ' + version + ' · Doğrulanmış açık IDB: ' + str(ready_count))
                elif state == 'no_open_idb':
                    if can_open_isolated:
                        self.ida = ida_reply['profile']
                        self.ida_status.setText('Uygun açık IDB bulunamadı · MCP ' + version + ' · Onaylı izole kopya görevde açılabilir')
                    else:
                        self.ida = None
                        self.ida_status.setText('Uygun açık IDB bulunamadı · MCP ' + version)
                        self.use_button.setEnabled(False)
                elif state == 'identity_unverified':
                    self.ida = None
                    reasons = [t['reason'] for t in targets.values() if t.get('reason')]
                    self.ida_status.setText(
                        'IDA kimliği doğrulanamadı (kilit/karantina/bağlantı)'
                        + (' · ' + reasons[0] if reasons else '')
                    )
                    self.use_button.setEnabled(False)
                else:
                    self.ida = None
                    reasons = [t['reason'] for t in targets.values() if t.get('reason')]
                    self.ida_status.setText(
                        'Hedef veya instance kimliği uyuşmuyor'
                        + (' · ' + reasons[0] if reasons else '')
                    )
                    self.use_button.setEnabled(False)
                route = ida_reply.get('route') or {}
                lines = [
                    '', '--- IDA MCP (ayrı LAB yeteneği) ---',
                    'Durum: ' + self.ida_status.text(),
                    'MCP sunucu: ' + str((ida_reply.get('server') or {}).get('name', 'ida')) + ' ' + version,
                ]
                if route:
                    lines.append('Tünel: ' + str(route.get('unit', '')) + ' (' + str(route.get('forward', '')) + ')')
                lines.append('Açık IDB listesi:')
                if open_dbs:
                    for row in open_dbs:
                        lines.append('  [' + str(row.get('instance_id', '')) + '] (' + str(row.get('status', '')) + ') ' + str(row.get('path', '')))
                else:
                    lines.append('  (açık IDB yok)')
                lines.append('Onaylı PE / IDB eşleşmeleri:')
                for sha, target in targets.items():
                    match_label = (
                        'Doğrulandı (instance ' + str(target.get('instance_id')) + ', lease/karantina uyumlu)'
                        if target.get('verified') else
                        'Kimlik doğrulanamadı (' + str(target.get('reason') or 'kilit/karantina') + ')'
                        if target.get('verification_blocked') else
                        'Kimlik uyuşmuyor (' + str(target.get('reason') or 'uyuşmazlık') + ')'
                        if target.get('identity_mismatch') else
                        'Açık değil · izole kopya açma yetkili'
                        if target.get('isolated_copy') else 'Açık değil'
                    )
                    lines.extend((
                        '  SHA256: ' + sha,
                        '  IDB: ' + target['database'],
                        '  Gömülü PE: ' + target['input_path'],
                        '  Eşleşme: ' + match_label,
                    ))
                self.inventory.appendPlainText('\n'.join(lines))
            elif self.ida_path:
                self.ida = None
                state = reply.get('ida_state')
                detail = reply.get('ida_error', 'Worker doğrulanamadı')
                session = reply.get('ida_session') or {}
                if state == 'tunnel_unverified':
                    text = 'SSH tüneli doğrulanamadı · ' + detail
                elif state == 'mcp_unreachable':
                    text = 'MCP yanıt vermiyor'
                    session_state = session.get('state')
                    if session_state == 'closed' or (session_state is None and session.get('observed') is True and session.get('active') is False):
                        text += ' · Windows kullanıcı oturumu kapalı'
                    elif session_state == 'active':
                        text += ' · Windows kullanıcı oturumu açık'
                    else:
                        text += ' · Oturum durumu: unknown'
                    if detail:
                        text += ' · ' + detail
                elif state == 'identity_mismatch':
                    text = 'Hedef veya instance kimliği uyuşmuyor · ' + detail
                else:
                    text = 'IDA hazır değil · ' + detail
                self.ida_status.setText(text)
                self.use_button.setEnabled(False)
        except TimeoutError:
            self.binding = self.checked = None
            self.hypervisor_context = None
            self.use_button.setEnabled(False)
            self.status.setText('Zaman aşımı: Worker doğrulama yanıt vermedi; LAB durumu değiştirilmedi.')
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            self.binding = self.checked = None
            self.hypervisor_context = None
            self.use_button.setEnabled(False)
            if error.splitlines()[-1:] == ['worker_pipe_unavailable']:
                self.status.setText('SSH doğrulandı · Kayıtlı Worker pipe’ı yanıt vermedi.')
            elif 'Kimlik uyuşmazlığı' in str(exc) or 'uyuşmuyor' in str(exc):
                self.status.setText(str(exc))
            else:
                self.status.setText('Worker bağlantısı doğrulanamadı. LAB durumunu ve enrollment kaydını kontrol edin.')
        finally:
            self._refresh_trust_controls()

    def show_unauthenticated_observation(self, policy_doc):
        """Display passive QGA or SSH-only (non-Worker) Linux observation honestly with execution blocked."""
        if not isinstance(policy_doc, dict):
            return
        self.binding = None
        self.guest_os_context = policy_doc.get('guest_os')
        self.lab_tool_policy = policy_doc
        self.use_button.setEnabled(False)
        src = policy_doc.get('evidence_source', 'ssh_readonly_probe_no_worker')
        gos = policy_doc.get('guest_os') or {}
        os_txt = format_guest_os_summary(gos)
        self.status.setText(
            f'Worker kayıtlı değil · Görev için ENGELLİ ({os_txt} · kaynak: {src})'
        )
        lines = list(policy_doc.get('summary_lines') or ())
        tools = policy_doc.get('tools') or []
        if tools:
            lines.append('')
            for t in tools:
                path_bit = f" · {t['path']}" if t.get('path') else ''
                sha_bit = f" [sha256:{t['sha256'][:12]}]" if t.get('sha256') else ''
                lines.append(f"  • {t['id']}: {t.get('integration_state', '?')}{path_bit}{sha_bit} — {t.get('status_label', '')}")
        self.inventory.setPlainText('\n'.join(lines))

    def _use(self):
        gos = self.guest_os_context if isinstance(self.guest_os_context, dict) else None
        if (self.binding is not None
                and self.checked == self.profiles.currentData()
                and (gos is None or (gos.get('trusted') is True and gos.get('family') in ('windows', 'linux')))):
            self.accept()

    def done(self, result):
        self._closed = True
        self._probe_seq += 1
        self._active_probe_seq = None
        self.timer.stop()
        if self.probe.state() != QProcess.NotRunning:
            self.probe.kill()
            self.probe.waitForFinished(1000)
        super().done(result)
