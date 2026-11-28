"""Phase 1D Qt Dynamic OpenAI-Compatible API Provider Management Panel.

Strictly vendor-neutral: zero hardcoded provider names, URLs, or model lists.
All persistence, URL/network policy, secret lifecycle, catalog sync, and reference-guard
enforcement flow exclusively through the audited Phase 1A/1B/1C backend:
  - `rea_api_provider_registry.ApiProviderRegistry`
  - `rea_api_secrets.SecretStore` + `redact_text`
  - `rea_api_provider_runtime` (`SqliteSecretReferenceGuard`, `inspect_api_provider_diagnostics`,
    `enumerate_api_provider_role_candidates`, `build_api_provider_profile`, `default_secret_store`)
  - `rea_openai_compatible_adapter.sync_account_catalog`
  - `rea_role_policy.test_model_connection`

Security & UX invariants:
  - Zero automatic network calls and zero automatic OS keyring lookups on dialog open.
  - Plaintext API keys are accepted only in masked QLineEdit.Password dialogs and cleared
    immediately after handoff to SecretStore; never written to logs, snapshots, or settings.
  - Draft form edits inside add/edit dialogs are isolated from committed registry state until
    explicitly saved; Cancel leaves committed registry untouched.
  - Irreversible destructive operations (delete provider/account/model, purge retained secret,
    endpoint rebind invalidating account bindings) require explicit operator confirmation and
    authoritative `SqliteSecretReferenceGuard` verification.
  - Async discovery / connection test workers use cancel events + monotonic generation tokens
    so switching selection or cancelling discards stale results cleanly.
"""
from __future__ import annotations

import copy
from decimal import Decimal, InvalidOperation
from pathlib import Path
import re
import threading
from typing import Any, Callable, Sequence

from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from rea_api_provider_registry import (
    ApiProviderRegistry,
    MAX_CONTEXT_TOKENS,
    MAX_DISPLAY_NAME_CHARS,
    MAX_MODEL_DISPLAY_NAME_CHARS,
    MAX_NOTES_CHARS,
    MAX_OUTPUT_TOKENS,
    MAX_RAW_MODEL_ID_CHARS,
    MIN_CONTEXT_TOKENS,
    MIN_OUTPUT_TOKENS,
    ModelCapabilities,
    ModelCatalogEntry,
    ModelPolicyLimits,
    ModelPricing,
    PROTOCOL_OPENAI_CHAT_COMPLETIONS,
    ProviderAccount,
    ProviderInstance,
    RegistryActiveReferenceError,
    RegistryError,
    RegistrySnapshot,
    VALID_CAPABILITY_PROVENANCES,
    VALID_CAPACITY_PROVENANCES,
    VALID_PRICING_PROVENANCES,
    VALID_REASONING_EFFORTS,
    VALID_REASONING_MODES,
    VALID_STRUCTURED_OUTPUT_MODES,
    VALID_USAGE_REPORTING,
    default_registry_dir,
    evaluate_connection_test_admission,
    evaluate_production_run_admission,
)
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    SqliteSecretReferenceGuard,
    api_provider_runtime_scope,
    build_api_provider_connection_test_profile,
    build_api_provider_profile,
    default_secret_store,
    inspect_api_provider_diagnostics,
)
from rea_api_secrets import SecretStore, SecretStoreError, redact_text
from rea_api_transport import HardenedApiTransport
from rea_api_url_policy import (
    DEFAULT_CHAT_COMPLETIONS_PATH,
    DEFAULT_MODELS_PATH,
    EndpointPaths,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    LOCAL_ACCESS_SCOPE_NONE,
    LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
    NetworkPolicy,
    UrlPolicyError,
)
from rea_openai_compatible_adapter import (
    CONNECTION_TEST_MAX_OUTPUT_TOKENS,
    resolve_connection_test_output_cap,
    resolve_connection_test_reasoning_effort,
    sync_account_catalog,
)
from rea_role_policy import test_model_connection
from rehkc_paths import data_dir


_api_workers: set[QThread] = set()

MAX_PRICE_PER_MILLION_MICROS = 100_000_000_000  # 100,000 USD / 1M tokens
_USD_DECIMAL_RE = re.compile(r'^[0-9]+(?:[.,][0-9]+)?$')


def parse_usd_per_million_to_micros(raw_text: str, *, field_label: str = 'Fiyat') -> int:
    """Strictly parse a USD / 1M token decimal string into exact integer micro-USD.

    Supports both Turkish comma (``0,12``) and dot (``0.12``) decimal separators without
    silent float rounding. Rejects empty input, mixed or repeated separators (e.g.
    ``1,234.56`` or ``0,1,2``), negative/non-finite numbers, more than 6 fractional
    digits, and values above ``MAX_PRICE_PER_MILLION_MICROS`` (100,000 USD / 1M).
    """
    if not isinstance(raw_text, str):
        raise ValueError(f'{field_label}: metin değer bekleniyor.')
    txt = raw_text.strip()
    if not txt:
        raise ValueError(
            f'{field_label}: boş bırakılamaz (ücretsiz için 0 veya 0,00 yazın; bilinmiyorsa kaynağı unknown seçin).'
        )
    if txt.startswith('-'):
        raise ValueError(f'{field_label}: negatif fiyat girilemez ({txt!r}).')
    if ',' in txt and '.' in txt:
        raise ValueError(
            f'{field_label}: hem virgül hem nokta birlikte kullanılamaz; yalnızca tek ondalık ayırıcı kullanın ({txt!r}).'
        )
    if txt.count(',') > 1 or txt.count('.') > 1:
        raise ValueError(f'{field_label}: birden fazla ondalık ayırıcı geçersiz ({txt!r}).')
    if not _USD_DECIMAL_RE.match(txt):
        raise ValueError(f'{field_label}: geçerli ondalık USD/1M değeri girin (örn. 0,12 veya 0.12): {txt!r}')
    normalized = txt.replace(',', '.')
    if '.' in normalized:
        frac = normalized.split('.', 1)[1]
        if len(frac) > 6:
            raise ValueError(
                f'{field_label}: en fazla 6 ondalık basamak desteklenir (sessiz yuvarlama yapılmaz): {txt!r}'
            )
    try:
        dec = Decimal(normalized)
    except InvalidOperation as exc:
        raise ValueError(f'{field_label}: geçersiz sayı ({txt!r}).') from exc
    if not dec.is_finite() or dec < 0:
        raise ValueError(f'{field_label}: sonlu ve negatif olmayan bir değer olmalı ({txt!r}).')
    scaled = dec * Decimal(1_000_000)
    micros = int(scaled)
    if Decimal(micros) != scaled:
        raise ValueError(f'{field_label}: tam mikro-USD dönüşümü yapılamadı ({txt!r}).')
    if micros > MAX_PRICE_PER_MILLION_MICROS:
        max_usd = MAX_PRICE_PER_MILLION_MICROS // 1_000_000
        raise ValueError(f'{field_label}: üst sınırı aşıyor (en fazla {max_usd} USD / 1M token).')
    return micros


def format_micros_to_usd_per_million(micros: int | None, *, decimal_sep: str = ',') -> str:
    """Format exact integer micro-USD / 1M tokens as a human-readable USD/1M decimal string."""
    if micros is None:
        return ''
    if isinstance(micros, bool) or not isinstance(micros, int) or micros < 0:
        raise ValueError(f'Geçersiz mikro-USD değeri: {micros!r}')
    if decimal_sep not in (',', '.'):
        raise ValueError(f'Geçersiz ondalık ayırıcı: {decimal_sep!r}')
    dec = Decimal(micros) / Decimal(1_000_000)
    raw = f'{dec:.6f}'
    whole, frac = raw.split('.', 1)
    frac = frac.rstrip('0')
    if len(frac) < 2:
        frac = frac.ljust(2, '0')
    return f'{whole}{decimal_sep}{frac}'


def connection_test_unit_price(pricing: dict[str, Any]) -> str:
    rates = []
    for label, key in (
        ('girdi', 'input_per_million_micros'),
        ('çıktı', 'output_per_million_micros'),
        ('önbellek', 'cache_read_per_million_micros'),
        ('reasoning', 'reasoning_per_million_micros'),
    ):
        value = pricing.get(key)
        if value is not None:
            rates.append(f'{label} {format_micros_to_usd_per_million(value)}')
    return 'Birim fiyat: ' + ((' · '.join(rates) + ' USD/1M token') if rates else 'bilinmiyor')


def confirm_api_connection_test(parent: QWidget, text: str) -> bool:
    dialog = QDialog(parent)
    dialog.setObjectName('api_connection_test_confirmation')
    dialog.setWindowTitle('Dış API Bağlantı Testi Onayı')
    layout = QVBoxLayout(dialog)
    details = QPlainTextEdit(dialog)
    details.setFont(dialog.font())
    details.setReadOnly(True)
    details.setPlainText(text)
    layout.addWidget(details)
    buttons = QDialogButtonBox(QDialogButtonBox.Yes | QDialogButtonBox.No, parent=dialog)
    send = buttons.button(QDialogButtonBox.Yes)
    cancel = buttons.button(QDialogButtonBox.No)
    send.setText('Gönder')
    send.setAutoDefault(False)
    cancel.setText('Hayır')
    cancel.setDefault(True)
    send.clicked.connect(dialog.accept)
    cancel.clicked.connect(dialog.reject)
    layout.addWidget(buttons)
    cancel.setFocus()
    viewport = parent.screen().availableGeometry()
    dialog.resize(min(620, viewport.width() - 24), min(425, viewport.height() - 36))
    return dialog.exec_() == QDialog.Accepted


def _worker_active(worker: QThread | None) -> bool:
    if worker is None:
        return False
    try:
        return bool(worker.isRunning())
    except RuntimeError:
        return False


def _sanitize_ui_error(exc: BaseException, known_secrets: Sequence[str] = ()) -> str:
    msg = redact_text(str(exc), known_secrets)
    return msg[:320] if len(msg) > 320 else msg


def discover_known_state_db_paths(extra_paths: Sequence[str | Path] = ()) -> tuple[list[Path], bool]:
    """Discover all known AnkaRe SQLite run state DBs under `data_dir() / 'goal-runs'`.

    Returns `(paths, allow_nonexistent_db)`:
    - When one or more `state.sqlite` files exist, returns all of them with `allow_nonexistent_db=False`.
    - When `goal-runs` has zero existing `state.sqlite` files, returns a sentinel path inside
      `goal-runs` with `allow_nonexistent_db=True` so `SqliteSecretReferenceGuard` stays fail-closed
      against symlinks/corrupt dirs while allowing unused providers to be deleted before any run exists.
    """
    found: dict[str, Path] = {}
    runs_root = data_dir() / 'goal-runs'
    if runs_root.is_symlink():
        # Fail closed: let SqliteSecretReferenceGuard see the symlink path directly.
        return [runs_root / 'state.sqlite'], False
    if runs_root.is_dir():
        try:
            for child in sorted(runs_root.iterdir(), key=lambda p: p.name):
                cand = child / 'state.sqlite'
                if cand.exists() or cand.is_symlink():
                    found[str(cand)] = cand
        except OSError:
            return [runs_root / 'state.sqlite'], False
    for extra in extra_paths or ():
        if not extra:
            continue
        p = Path(extra)
        if p.exists() or p.is_symlink():
            found[str(p)] = p
    if found:
        return sorted(found.values(), key=lambda p: str(p)), False
    # No runs exist yet: ensure goal-runs parent exists (or use data_dir) cleanly with sentinel.
    parent = runs_root if runs_root.is_dir() else data_dir()
    if not parent.exists():
        try:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        except OSError:
            return [], False
    return [parent / '_no_active_runs_sentinel.sqlite'], True


def build_authoritative_reference_guard(
    registry_dir: Path,
    *,
    state_db_paths_provider: Callable[[], Sequence[str | Path]] | None = None,
    extra_state_paths: Sequence[str | Path] = (),
) -> SqliteSecretReferenceGuard:
    """Build a fresh authoritative `SqliteSecretReferenceGuard` for destructive GUI operations."""
    if state_db_paths_provider is not None:
        raw_paths = [Path(p) for p in state_db_paths_provider()]
        return SqliteSecretReferenceGuard(
            raw_paths,
            registry_dir=registry_dir,
            scope_complete=True,
            allow_nonexistent_db=False,
        )
    paths, allow_missing = discover_known_state_db_paths(extra_state_paths)
    return SqliteSecretReferenceGuard(
        paths,
        registry_dir=registry_dir,
        scope_complete=True,
        allow_nonexistent_db=allow_missing,
    )


# ---------------------------------------------------------------------------
# Cancellable Async Workers (Discovery & Explicit Model Test)
# ---------------------------------------------------------------------------


class ApiDiscoveryWorker(QThread):
    """Cancellable `GET /models` account-scoped discovery worker with generation token."""

    completed = pyqtSignal(int, dict)

    def __init__(
        self,
        *,
        generation: int,
        registry: ApiProviderRegistry,
        instance_id: str,
        account_id: str,
        transport: HardenedApiTransport | None = None,
        allow_pagination: bool = False,
        expected_revision: int | None = None,
        cancel_event: threading.Event | None = None,
    ):
        super().__init__()
        self.generation = int(generation)
        self.registry = registry
        self.instance_id = instance_id
        self.account_id = account_id
        self.transport = transport
        self.allow_pagination = bool(allow_pagination)
        self.expected_revision = expected_revision
        self.cancel_event = cancel_event if cancel_event is not None else threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def _check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise RuntimeError('discovery_cancelled_by_operator')

    def run(self) -> None:
        try:
            self._check_cancelled()
            result, snap = sync_account_catalog(
                self.registry,
                instance_id=self.instance_id,
                account_id=self.account_id,
                transport=self.transport,
                allow_pagination=self.allow_pagination,
                expected_revision=self.expected_revision,
                check=self._check_cancelled,
            )
            payload = {
                'ok': bool(result.ok),
                'cancelled': self.cancel_event.is_set(),
                'status': result.status,
                'error_code': result.error_code,
                'http_status': result.http_status,
                'observed_count': len(result.observations),
                'catalog_complete': result.catalog_complete,
                'elapsed_seconds': result.elapsed_seconds,
                'revision': snap.revision,
                'instance_id': self.instance_id,
                'account_id': self.account_id,
            }
            self.completed.emit(self.generation, payload)
        except Exception as exc:
            cancelled = self.cancel_event.is_set() or 'discovery_cancelled_by_operator' in str(exc)
            self.completed.emit(
                self.generation,
                {
                    'ok': False,
                    'cancelled': cancelled,
                    'status': 'cancelled' if cancelled else 'error',
                    'error': _sanitize_ui_error(exc),
                    'instance_id': self.instance_id,
                    'account_id': self.account_id,
                },
            )


class ApiModelConnectionTestWorker(QThread):
    """Explicit operator-triggered single-model readiness test over audited `test_model_connection`."""

    completed = pyqtSignal(int, dict)

    def __init__(
        self,
        *,
        generation: int,
        profile: dict[str, Any],
        registry: ApiProviderRegistry,
        transfer: dict[str, bool],
        transport: HardenedApiTransport | None = None,
        cancel_event: threading.Event | None = None,
        allow_disabled_for_roles_test_only: bool = False,
        target_identity: tuple[str, str, str] | None = None,
        enabled_for_roles_before: bool = False,
    ):
        super().__init__()
        self.generation = int(generation)
        self.profile = copy.deepcopy(profile)
        self.registry = registry
        self.transfer = copy.deepcopy(transfer)
        self.transport = transport
        self.cancel_event = cancel_event if cancel_event is not None else threading.Event()
        self.allow_disabled_for_roles_test_only = bool(allow_disabled_for_roles_test_only)
        self.target_identity = target_identity
        self.enabled_for_roles_before = bool(enabled_for_roles_before)

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def _check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise RuntimeError('Bağlantı testi iptal edildi.')

    def run(self) -> None:
        if self.cancel_event.is_set():
            self.completed.emit(
                self.generation,
                {
                    'ok': False,
                    'cancelled': True,
                    'reason': 'Test iptal edildi.',
                    'target_identity': self.target_identity,
                    'connection_test_only': True,
                    'actual_model_verified': False,
                    'enabled_for_roles_before': self.enabled_for_roles_before,
                    'enabled_for_roles_unchanged': True,
                },
            )
            return
        try:
            ctx = ApiProviderRuntimeContext(
                registries={self.registry.directory: self.registry},
                transport=self.transport,
                receipt_v2=True,
            )
            with api_provider_runtime_scope(ctx):
                res = test_model_connection(
                    self.profile,
                    transfer=self.transfer,
                    allow_disabled_for_roles_test_only=self.allow_disabled_for_roles_test_only,
                    check=self._check_cancelled,
                )
            res = dict(res)
            res['cancelled'] = self.cancel_event.is_set()
            res['target_identity'] = self.target_identity
            res['connection_test_only'] = True
            res['actual_model_verified'] = False
            res['enabled_for_roles_before'] = self.enabled_for_roles_before
            res['enabled_for_roles_unchanged'] = True
            if 'reason' in res and isinstance(res['reason'], str):
                res['reason'] = redact_text(res['reason'])[:320]
            self.completed.emit(self.generation, res)
        except Exception as exc:
            self.completed.emit(
                self.generation,
                {
                    'ok': False,
                    'cancelled': self.cancel_event.is_set(),
                    'provider': 'api_provider',
                    'model': self.profile.get('model'),
                    'reason': _sanitize_ui_error(exc),
                    'target_identity': self.target_identity,
                    'connection_test_only': True,
                    'actual_model_verified': False,
                    'enabled_for_roles_before': self.enabled_for_roles_before,
                    'enabled_for_roles_unchanged': True,
                },
            )


# ---------------------------------------------------------------------------
# Draft Form Dialogs (Isolated Drafts — Backend Validates Everything)
# ---------------------------------------------------------------------------


class ProviderInstanceDialog(QDialog):
    """Draft form to create or edit a generic OpenAI-compatible ProviderInstance."""

    def __init__(self, parent=None, *, instance: ProviderInstance | None = None):
        super().__init__(parent)
        self._existing = instance
        is_edit = instance is not None
        self.setWindowTitle('API Sağlayıcısını Düzenle' if is_edit else 'Yeni OpenAI-Uyumlu API Sağlayıcısı Ekle')
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        note = QLabel(
            'Genel OpenAI-uyumlu sağlayıcı tanımı (tedarikçi bağımsız). '
            'Varsayılan HTTPS zorunludur; TLS sertifika doğrulaması kapatılamaz ve HTTP yönlendirme takibi kapalıdır.'
        )
        note.setWordWrap(True)
        note.setTextFormat(Qt.PlainText)
        lay.addWidget(note)

        form = QFormLayout()
        form.setSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.display_name_edit = QLineEdit(instance.display_name if is_edit else '')
        self.display_name_edit.setMaxLength(MAX_DISPLAY_NAME_CHARS)
        self.display_name_edit.setPlaceholderText('Örn: Kurum OpenAI Uç Noktası veya Sağlayıcı A')
        form.addRow('Görünen ad:', self.display_name_edit)

        self.protocol_combo = QComboBox()
        self.protocol_combo.addItem('OpenAI-Uyumlu Chat Completions (openai_chat_completions)', PROTOCOL_OPENAI_CHAT_COMPLETIONS)
        form.addRow('Protokol:', self.protocol_combo)

        self.base_url_edit = QLineEdit(instance.base_url if is_edit else '')
        self.base_url_edit.setPlaceholderText('https://api.ornek-saglayici.invalid/v1')
        form.addRow('Base URL:', self.base_url_edit)

        self.models_path_edit = QLineEdit(
            instance.endpoint_paths.models_path if is_edit else DEFAULT_MODELS_PATH
        )
        self.models_path_edit.setPlaceholderText('/models')
        form.addRow('Modeller yolu (models_path):', self.models_path_edit)

        self.chat_path_edit = QLineEdit(
            instance.endpoint_paths.chat_completions_path if is_edit else DEFAULT_CHAT_COMPLETIONS_PATH
        )
        self.chat_path_edit.setPlaceholderText('/chat/completions')
        form.addRow('Tamamlama yolu (chat_completions_path):', self.chat_path_edit)

        self.local_http_check = QCheckBox('Yerel / Özel Ağ şifresiz HTTP izni (local_http_opt_in · yalnızca loopback/RFC1918)')
        self.local_http_check.setChecked(bool(instance.network_policy.local_http_opt_in) if is_edit else False)
        form.addRow('', self.local_http_check)

        self.local_scope_combo = QComboBox()
        self.local_scope_combo.addItem('Yalnız loopback (127.0.0.1 / ::1)', LOCAL_ACCESS_SCOPE_LOOPBACK)
        self.local_scope_combo.addItem('Loopback + Özel LAN (RFC1918)', LOCAL_ACCESS_SCOPE_PRIVATE_LAN)
        if is_edit and instance.network_policy.local_access_scope == LOCAL_ACCESS_SCOPE_PRIVATE_LAN:
            self.local_scope_combo.setCurrentIndex(1)
        form.addRow('Yerel erişim kapsamı:', self.local_scope_combo)

        self.enabled_check = QCheckBox('Sağlayıcı etkin (devre dışı bırakılırsa bağlı görevler gönderim öncesi engellenir)')
        self.enabled_check.setChecked(bool(instance.enabled) if is_edit else True)
        form.addRow('', self.enabled_check)

        self.notes_edit = QLineEdit(instance.notes if is_edit else '')
        self.notes_edit.setMaxLength(MAX_NOTES_CHARS)
        self.notes_edit.setPlaceholderText('İsteğe bağlı operatör notu (sır/anahtar yazmayın)')
        form.addRow('Notlar:', self.notes_edit)

        lay.addLayout(form)

        # Explicit rebind confirmation checkbox (shown ONLY when editing an existing instance)
        self.rebind_confirm_check = QCheckBox(
            'Uç nokta/origin değişikliğini ve bağlı hesapların yeniden bağlama (rebind_required) durumuna alınmasını onaylıyorum'
        )
        self.rebind_confirm_check.setChecked(False)
        self.rebind_confirm_check.setVisible(is_edit)
        lay.addWidget(self.rebind_confirm_check)

        self.error_label = QLabel('')
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.PlainText)
        self.error_label.setStyleSheet('color: #B91C1C; font-weight: 600;')
        self.error_label.setVisible(False)
        lay.addWidget(self.error_label)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Save).setText('Kaydet')
        self.buttons.button(QDialogButtonBox.Cancel).setText('İptal')
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

        self.local_http_check.toggled.connect(self._sync_policy_ui)
        self._sync_policy_ui()

    def _sync_policy_ui(self) -> None:
        self.local_scope_combo.setEnabled(self.local_http_check.isChecked())

    def set_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))

    def build_payload(self) -> dict[str, Any]:
        local_http = self.local_http_check.isChecked()
        net_pol = NetworkPolicy(
            require_https=not local_http,
            local_http_opt_in=local_http,
            local_access_scope=self.local_scope_combo.currentData() if local_http else LOCAL_ACCESS_SCOPE_NONE,
            verify_certificates=True,
            follow_redirects=False,
        )
        ep_paths = EndpointPaths(
            models_path=self.models_path_edit.text().strip() or DEFAULT_MODELS_PATH,
            chat_completions_path=self.chat_path_edit.text().strip() or DEFAULT_CHAT_COMPLETIONS_PATH,
        )
        return {
            'display_name': self.display_name_edit.text().strip(),
            'protocol': self.protocol_combo.currentData(),
            'base_url': self.base_url_edit.text().strip(),
            'endpoint_paths': ep_paths,
            'network_policy': net_pol,
            'enabled': self.enabled_check.isChecked(),
            'notes': self.notes_edit.text().strip(),
            'allow_rebind_invalidation': self.rebind_confirm_check.isChecked(),
        }


class ProviderAccountDialog(QDialog):
    """Draft form to create a new account (with masked secret input) or edit account metadata."""

    def __init__(self, parent=None, *, instance: ProviderInstance, account: ProviderAccount | None = None):
        super().__init__(parent)
        self._existing = account
        is_edit = account is not None
        self.setWindowTitle(
            f'Hesap Bilgilerini Düzenle — {instance.display_name}'
            if is_edit
            else f'Hesap / API Anahtarı Ekle — {instance.display_name}'
        )
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        info = QLabel(
            f'Sağlayıcı: {instance.display_name} ({instance.canonical_origin})\n'
            'API anahtarı doğrudan SecretStore (OS Keyring) içine yazılır; registry.json, rol politikası, '
            'loglar ve çalışma kayıtları düz metin anahtar saklamaz.'
        )
        info.setWordWrap(True)
        info.setTextFormat(Qt.PlainText)
        lay.addWidget(info)

        form = QFormLayout()
        form.setSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.label_edit = QLineEdit(account.display_label if is_edit else '')
        self.label_edit.setMaxLength(MAX_DISPLAY_NAME_CHARS)
        self.label_edit.setPlaceholderText('Örn: Birincil Anahtar veya Yedek Kota Hesabı')
        form.addRow('Hesap etiketi:', self.label_edit)

        self.secret_edit = QLineEdit()
        self.secret_edit.setEchoMode(QLineEdit.Password)
        self.secret_edit.setPlaceholderText('API anahtarı (maskeli giriş · kayıttan sonra temizlenir)')
        if not is_edit:
            form.addRow('API Anahtarı:', self.secret_edit)

        self.enabled_check = QCheckBox('Hesap etkin')
        self.enabled_check.setChecked(bool(account.enabled) if is_edit else True)
        form.addRow('', self.enabled_check)

        self.default_check = QCheckBox('Bu sağlayıcı için varsayılan hesap yap')
        self.default_check.setChecked(bool(account.is_default_for_instance) if is_edit else False)
        form.addRow('', self.default_check)

        lay.addLayout(form)

        self.error_label = QLabel('')
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.PlainText)
        self.error_label.setStyleSheet('color: #B91C1C; font-weight: 600;')
        self.error_label.setVisible(False)
        lay.addWidget(self.error_label)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Save).setText('Kaydet')
        self.buttons.button(QDialogButtonBox.Cancel).setText('İptal')
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

    def clear_secret_input(self) -> None:
        self.secret_edit.clear()

    def set_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))


class RotateSecretDialog(QDialog):
    """Masked dialog to rotate an account API key (automatically retains previous secret version)."""

    def __init__(self, parent=None, *, instance: ProviderInstance, account: ProviderAccount):
        super().__init__(parent)
        self.setWindowTitle(f'API Anahtarını Döndür / Yeniden Bağla — {account.display_label}')
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        needs_rebind = (
            account.binding_state != 'bound'
            or account.bound_origin != instance.canonical_origin
            or account.bound_endpoint != instance.approved_endpoint_binding
        )
        msg = (
            f'Hesap: {account.display_label} (mevcut sürüm: v{account.secret_ref.version}, ipucu: {account.secret_ref.masked_hint})\n'
            'Eski anahtar sürümü otomatik olarak saklı sürümlerde (retained_secret_refs) tutulur; '
            'böylece aktif/duraklatılmış görevler bozulmadan devam edebilir.'
        )
        if needs_rebind:
            msg += (
                '\nUYARI: Bu hesap uç nokta/origin değişikliği nedeniyle yeniden bağlama (rebind_required) bekliyor. '
                'Yeni anahtarı bu uç noktaya bağlamak için aşağıdaki onay kutularını işaretleyin.'
            )
        lbl = QLabel(msg)
        lbl.setWordWrap(True)
        lbl.setTextFormat(Qt.PlainText)
        lay.addWidget(lbl)

        form = QFormLayout()
        form.setSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.new_secret_edit = QLineEdit()
        self.new_secret_edit.setEchoMode(QLineEdit.Password)
        self.new_secret_edit.setPlaceholderText('Yeni API anahtarı (maskeli giriş)')
        form.addRow('Yeni API Anahtarı:', self.new_secret_edit)
        lay.addLayout(form)

        self.allow_origin_rebind = QCheckBox('Yeni origin için yeniden bağlamaya açıkça izin ver (allow_origin_rebind)')
        self.allow_endpoint_rebind = QCheckBox('Yeni uç nokta demeti için yeniden bağlamaya açıkça izin ver (allow_endpoint_rebind)')
        self.enable_after_rebind = QCheckBox('Yeniden bağlama sonrası hesabı etkinleştir (enable_after_rebind)')
        self.allow_origin_rebind.setVisible(needs_rebind)
        self.allow_endpoint_rebind.setVisible(needs_rebind)
        self.enable_after_rebind.setVisible(needs_rebind)
        lay.addWidget(self.allow_origin_rebind)
        lay.addWidget(self.allow_endpoint_rebind)
        lay.addWidget(self.enable_after_rebind)

        self.error_label = QLabel('')
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.PlainText)
        self.error_label.setStyleSheet('color: #B91C1C; font-weight: 600;')
        self.error_label.setVisible(False)
        lay.addWidget(self.error_label)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Save).setText('Anahtarı Döndür')
        self.buttons.button(QDialogButtonBox.Cancel).setText('İptal')
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

    def clear_secret_input(self) -> None:
        self.new_secret_edit.clear()

    def set_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))


class ApiModelDialog(QDialog):
    """Draft form for adding a manual exact raw_model_id or editing model capabilities, policy limits, and pricing."""

    def __init__(
        self,
        parent=None,
        *,
        instance: ProviderInstance,
        account: ProviderAccount,
        entry: ModelCatalogEntry | None = None,
    ):
        super().__init__(parent)
        self._instance = instance
        self._account = account
        self._existing = entry
        is_edit = entry is not None
        self.setWindowTitle(
            f'Model Yetenek ve Parametreleri — {entry.raw_model_id}'
            if is_edit
            else f'Manuel Tam Model ID Ekle — {instance.display_name} / {account.display_label}'
        )
        self.setMinimumWidth(640)
        lay = QVBoxLayout(self)
        lay.setSpacing(8)

        caps = entry.capabilities if is_edit else ModelCapabilities()
        pol = entry.policy_limits if is_edit else ModelPolicyLimits()
        prc = entry.pricing if is_edit else ModelPricing()

        # 1. Identity & enablement
        id_grp = QGroupBox('Model Kimliği ve Rol Durumu')
        id_form = QFormLayout(id_grp)
        id_form.setSpacing(6)
        id_form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.raw_model_id_edit = QLineEdit(entry.raw_model_id if is_edit else '')
        self.raw_model_id_edit.setMaxLength(MAX_RAW_MODEL_ID_CHARS)
        self.raw_model_id_edit.setReadOnly(is_edit)
        self.raw_model_id_edit.setPlaceholderText('Tam model kimliği (büyük/küçük harf, /, :, . korunur)')
        id_form.addRow('Tam Model ID (raw_model_id):', self.raw_model_id_edit)

        self.display_name_edit = QLineEdit(entry.display_name if is_edit else '')
        self.display_name_edit.setMaxLength(MAX_MODEL_DISPLAY_NAME_CHARS)
        self.display_name_edit.setPlaceholderText('Boş bırakılırsa raw_model_id kullanılır')
        id_form.addRow('Görünen ad:', self.display_name_edit)

        self.enabled_for_roles_check = QCheckBox('Rol seçicilerde etkin (enabled_for_roles)')
        self.enabled_for_roles_check.setChecked(bool(entry.enabled_for_roles) if is_edit else False)
        id_form.addRow('', self.enabled_for_roles_check)

        self.availability_combo = QComboBox()
        if is_edit:
            cur_av = entry.availability_state
            self.availability_combo.addItem(f'Mevcut durum ({cur_av})', cur_av)
            if cur_av != 'disabled_by_user':
                self.availability_combo.addItem('Kullanıcı tarafından devre dışı (disabled_by_user)', 'disabled_by_user')
            elif entry.discovery_source == 'manual_exact_id':
                self.availability_combo.addItem('Manuel doğrulanmadı (manual_unverified)', 'manual_unverified')
            else:
                self.availability_combo.addItem('Keşfedilen canlı (discovered_live)', 'discovered_live')
            id_form.addRow('Kullanılabilirlik durumu:', self.availability_combo)
        lay.addWidget(id_grp)

        # 2. Capabilities (strict provenance — unknown stays None, never fabricated)
        cap_grp = QGroupBox('Model Yetenekleri (Bilinmeyen değerler tahmin edilmez; üretim kabulü için açık beyan/doğrulama gerekir)')
        cap_grid = QGridLayout(cap_grp)
        cap_grid.setSpacing(6)

        cap_grid.addWidget(QLabel('Bağlam penceresi kaynağı:'), 0, 0)
        self.ctx_prov_combo = QComboBox()
        for p_val in ('unknown', 'user_declared', 'remote_declared', 'observed', 'probe_verified'):
            self.ctx_prov_combo.addItem(p_val, p_val)
        self.ctx_prov_combo.setCurrentIndex(max(0, self.ctx_prov_combo.findData(caps.context_window_provenance)))
        cap_grid.addWidget(self.ctx_prov_combo, 0, 1)

        cap_grid.addWidget(QLabel('Bağlam (token):'), 0, 2)
        self.ctx_tokens_spin = QSpinBox()
        self.ctx_tokens_spin.setRange(MIN_CONTEXT_TOKENS, MAX_CONTEXT_TOKENS)
        self.ctx_tokens_spin.setSingleStep(1024)
        self.ctx_tokens_spin.setValue(caps.context_window_tokens if caps.context_window_tokens is not None else 16384)
        cap_grid.addWidget(self.ctx_tokens_spin, 0, 3)

        cap_grid.addWidget(QLabel('Maks çıktı kaynağı:'), 1, 0)
        self.out_prov_combo = QComboBox()
        for p_val in ('unknown', 'user_declared', 'remote_declared', 'observed', 'probe_verified'):
            self.out_prov_combo.addItem(p_val, p_val)
        self.out_prov_combo.setCurrentIndex(max(0, self.out_prov_combo.findData(caps.max_output_provenance)))
        cap_grid.addWidget(self.out_prov_combo, 1, 1)

        cap_grid.addWidget(QLabel('Maks çıktı (token):'), 1, 2)
        self.out_tokens_spin = QSpinBox()
        self.out_tokens_spin.setRange(MIN_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS)
        self.out_tokens_spin.setSingleStep(256)
        self.out_tokens_spin.setValue(caps.max_output_tokens if caps.max_output_tokens is not None else 1024)
        cap_grid.addWidget(self.out_tokens_spin, 1, 3)

        cap_grid.addWidget(QLabel('Yapılandırılmış çıktı kaynağı:'), 2, 0)
        self.so_prov_combo = QComboBox()
        for p_val in ('unknown', 'user_declared', 'remote_declared', 'observed', 'probe_verified', 'unsupported'):
            self.so_prov_combo.addItem(p_val, p_val)
        self.so_prov_combo.setCurrentIndex(max(0, self.so_prov_combo.findData(caps.structured_output_provenance)))
        cap_grid.addWidget(self.so_prov_combo, 2, 1)

        cap_grid.addWidget(QLabel('Şema modu:'), 2, 2)
        self.so_mode_combo = QComboBox()
        for m_val in ('json_schema_strict', 'json_object_prompt_guided', 'prompt_only_strict_parse'):
            self.so_mode_combo.addItem(m_val, m_val)
        if caps.structured_output_mode in VALID_STRUCTURED_OUTPUT_MODES:
            self.so_mode_combo.setCurrentIndex(max(0, self.so_mode_combo.findData(caps.structured_output_mode)))
        cap_grid.addWidget(self.so_mode_combo, 2, 3)

        cap_grid.addWidget(QLabel('Thinking / Reasoning kaynağı:'), 3, 0)
        self.rs_prov_combo = QComboBox()
        for p_val in ('unknown', 'user_declared', 'remote_declared', 'observed', 'probe_verified', 'unsupported'):
            self.rs_prov_combo.addItem(p_val, p_val)
        self.rs_prov_combo.setCurrentIndex(max(0, self.rs_prov_combo.findData(caps.reasoning_provenance)))
        cap_grid.addWidget(self.rs_prov_combo, 3, 1)

        cap_grid.addWidget(QLabel('Reasoning modu:'), 3, 2)
        self.rs_mode_combo = QComboBox()
        for m_val in ('none', 'openai_reasoning_effort', 'thinking_budget_tokens'):
            self.rs_mode_combo.addItem(m_val, m_val)
        if caps.reasoning_mode in VALID_REASONING_MODES:
            self.rs_mode_combo.setCurrentIndex(max(0, self.rs_mode_combo.findData(caps.reasoning_mode)))
        cap_grid.addWidget(self.rs_mode_combo, 3, 3)

        eff_row = QHBoxLayout()
        eff_row.addWidget(QLabel('İzinli effort düzeyleri:'))
        self.effort_checks: dict[str, QCheckBox] = {}
        for eff in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'):
            cb = QCheckBox(eff)
            cb.setChecked(eff in caps.reasoning_allowed_efforts)
            self.effort_checks[eff] = cb
            eff_row.addWidget(cb)
        eff_row.addStretch(1)
        cap_grid.addLayout(eff_row, 4, 0, 1, 4)

        cap_grid.addWidget(QLabel('Temperature desteği:'), 5, 0)
        self.temp_combo = QComboBox()
        self.temp_combo.addItem('Bilinmiyor (None)', None)
        self.temp_combo.addItem('Destekliyor (True)', True)
        self.temp_combo.addItem('Desteklemiyor (False)', False)
        self.temp_combo.setCurrentIndex(0 if caps.temperature_supported is None else (1 if caps.temperature_supported else 2))
        cap_grid.addWidget(self.temp_combo, 5, 1)

        cap_grid.addWidget(QLabel('Kullanım (usage) bildirimi:'), 5, 2)
        self.usage_combo = QComboBox()
        for u_val in ('unknown', 'reported', 'partial', 'omitted'):
            self.usage_combo.addItem(u_val, u_val)
        self.usage_combo.setCurrentIndex(max(0, self.usage_combo.findData(caps.usage_reporting)))
        cap_grid.addWidget(self.usage_combo, 5, 3)

        lay.addWidget(cap_grp)

        # 3. Optional Operator Policy Ceilings & Honest Pricing
        pol_prc_row = QHBoxLayout()
        pol_grp = QGroupBox('Operatör Politika Üst Sınırları (İsteğe Bağlı)')
        pol_lay = QFormLayout(pol_grp)
        self.pol_in_check = QCheckBox('Maks girdi sınırı:')
        self.pol_in_check.setChecked(pol.max_input_tokens_policy is not None)
        self.pol_in_spin = QSpinBox()
        self.pol_in_spin.setRange(MIN_CONTEXT_TOKENS, MAX_CONTEXT_TOKENS)
        self.pol_in_spin.setSingleStep(1024)
        self.pol_in_spin.setValue(pol.max_input_tokens_policy if pol.max_input_tokens_policy is not None else 16384)
        pol_lay.addRow(self.pol_in_check, self.pol_in_spin)

        self.pol_out_check = QCheckBox('Maks çıktı sınırı:')
        self.pol_out_check.setChecked(pol.max_output_tokens_policy is not None)
        self.pol_out_spin = QSpinBox()
        self.pol_out_spin.setRange(MIN_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS)
        self.pol_out_spin.setSingleStep(256)
        self.pol_out_spin.setValue(pol.max_output_tokens_policy if pol.max_output_tokens_policy is not None else 1024)
        pol_lay.addRow(self.pol_out_check, self.pol_out_spin)
        pol_prc_row.addWidget(pol_grp, 1)

        prc_grp = QGroupBox('Birim Fiyatlandırma (USD / 1M token; bilinmiyorsa unknown)')
        prc_lay = QFormLayout(prc_grp)
        prc_lay.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.prc_prov_combo = QComboBox()
        for pv in ('unknown', 'user_declared', 'remote_declared', 'observed'):
            self.prc_prov_combo.addItem(pv, pv)
        self.prc_prov_combo.setCurrentIndex(max(0, self.prc_prov_combo.findData(prc.pricing_provenance)))
        prc_lay.addRow('Fiyat kaynağı:', self.prc_prov_combo)

        self.prc_in_edit = QLineEdit()
        self.prc_in_edit.setPlaceholderText('örn. 0,12 veya 0.12 (0 = ücretsiz)')
        self.prc_in_edit.setToolTip(
            '1M girdi token başına USD fiyatı (virgül veya nokta, en fazla 6 ondalık; iç depolama tam mikro-USD)'
        )
        if prc.pricing_provenance != 'unknown' and prc.input_per_million_micros is not None:
            self.prc_in_edit.setText(format_micros_to_usd_per_million(prc.input_per_million_micros))
        prc_lay.addRow('Girdi (USD / 1M):', self.prc_in_edit)

        self.prc_out_edit = QLineEdit()
        self.prc_out_edit.setPlaceholderText('örn. 0,50 veya 0.50 (0 = ücretsiz)')
        self.prc_out_edit.setToolTip(
            '1M çıktı token başına USD fiyatı (virgül veya nokta, en fazla 6 ondalık; iç depolama tam mikro-USD)'
        )
        if prc.pricing_provenance != 'unknown' and prc.output_per_million_micros is not None:
            self.prc_out_edit.setText(format_micros_to_usd_per_million(prc.output_per_million_micros))
        prc_lay.addRow('Çıktı (USD / 1M):', self.prc_out_edit)

        self.prc_micros_hint_label = QLabel('')
        self.prc_micros_hint_label.setWordWrap(True)
        self.prc_micros_hint_label.setTextFormat(Qt.PlainText)
        prc_lay.addRow('', self.prc_micros_hint_label)
        pol_prc_row.addWidget(prc_grp, 1)
        lay.addLayout(pol_prc_row)

        self.admission_preview_label = QLabel('')
        self.admission_preview_label.setWordWrap(True)
        self.admission_preview_label.setTextFormat(Qt.PlainText)
        lay.addWidget(self.admission_preview_label)

        self.error_label = QLabel('')
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.PlainText)
        self.error_label.setStyleSheet('color: #B91C1C; font-weight: 600;')
        self.error_label.setVisible(False)
        lay.addWidget(self.error_label)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Save).setText('Kaydet')
        self.buttons.button(QDialogButtonBox.Cancel).setText('İptal')
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

        for sig in (
            self.ctx_prov_combo.currentIndexChanged,
            self.out_prov_combo.currentIndexChanged,
            self.so_prov_combo.currentIndexChanged,
            self.rs_prov_combo.currentIndexChanged,
            self.rs_mode_combo.currentIndexChanged,
            self.pol_in_check.toggled,
            self.pol_out_check.toggled,
            self.prc_prov_combo.currentIndexChanged,
            self.prc_in_edit.textChanged,
            self.prc_out_edit.textChanged,
            self.enabled_for_roles_check.toggled,
            self.ctx_tokens_spin.valueChanged,
            self.out_tokens_spin.valueChanged,
            self.pol_in_spin.valueChanged,
            self.pol_out_spin.valueChanged,
        ):
            sig.connect(lambda *_: self._sync_field_states())
        if is_edit:
            self.availability_combo.currentIndexChanged.connect(lambda *_: self._sync_field_states())
        self._sync_field_states()

    def _sync_field_states(self) -> None:
        self.ctx_tokens_spin.setEnabled(self.ctx_prov_combo.currentData() != 'unknown')
        self.out_tokens_spin.setEnabled(self.out_prov_combo.currentData() != 'unknown')
        so_prov = self.so_prov_combo.currentData()
        self.so_mode_combo.setEnabled(so_prov not in ('unknown', 'unsupported'))
        rs_prov = self.rs_prov_combo.currentData()
        rs_enabled = rs_prov not in ('unknown', 'unsupported')
        self.rs_mode_combo.setEnabled(rs_enabled)
        eff_enabled = rs_enabled and self.rs_mode_combo.currentData() == 'openai_reasoning_effort'
        for cb in self.effort_checks.values():
            cb.setEnabled(eff_enabled)
        self.pol_in_spin.setEnabled(self.pol_in_check.isChecked())
        self.pol_out_spin.setEnabled(self.pol_out_check.isChecked())
        prc_known = self.prc_prov_combo.currentData() != 'unknown'
        self.prc_in_edit.setEnabled(prc_known)
        self.prc_out_edit.setEnabled(prc_known)
        if not prc_known:
            self.prc_micros_hint_label.setText(
                'Bilinmiyor (unknown): fiyat kaydedilmez; sıfır fiyat (0,00) ile karıştırılmaz.'
            )
        else:
            try:
                in_m = parse_usd_per_million_to_micros(self.prc_in_edit.text(), field_label='Girdi fiyatı')
                out_m = parse_usd_per_million_to_micros(self.prc_out_edit.text(), field_label='Çıktı fiyatı')
                self.prc_micros_hint_label.setText(
                    f'İç depolama: girdi={in_m:,} · çıktı={out_m:,} mikro-USD / 1M token'
                )
            except ValueError as exc:
                self.prc_micros_hint_label.setText(str(exc))
        self._update_admission_preview()

    def build_model_objects(self) -> tuple[ModelCapabilities, ModelPolicyLimits, ModelPricing]:
        ctx_prov = self.ctx_prov_combo.currentData()
        out_prov = self.out_prov_combo.currentData()
        so_prov = self.so_prov_combo.currentData()
        rs_prov = self.rs_prov_combo.currentData()
        rs_mode = None if rs_prov in ('unknown', 'unsupported') else self.rs_mode_combo.currentData()
        efforts: tuple[str, ...] = ()
        if rs_mode == 'openai_reasoning_effort':
            efforts = tuple(eff for eff, cb in self.effort_checks.items() if cb.isChecked())
        caps = ModelCapabilities(
            context_window_tokens=None if ctx_prov == 'unknown' else int(self.ctx_tokens_spin.value()),
            context_window_provenance=ctx_prov,
            max_output_tokens=None if out_prov == 'unknown' else int(self.out_tokens_spin.value()),
            max_output_provenance=out_prov,
            structured_output_mode=None if so_prov in ('unknown', 'unsupported') else self.so_mode_combo.currentData(),
            structured_output_provenance=so_prov,
            reasoning_mode=rs_mode,
            reasoning_provenance=rs_prov,
            reasoning_allowed_efforts=efforts,
            temperature_supported=self.temp_combo.currentData(),
            streaming_supported=self._existing.capabilities.streaming_supported if self._existing else None,
            usage_reporting=self.usage_combo.currentData(),
        )
        pol = ModelPolicyLimits(
            max_input_tokens_policy=int(self.pol_in_spin.value()) if self.pol_in_check.isChecked() else None,
            max_output_tokens_policy=int(self.pol_out_spin.value()) if self.pol_out_check.isChecked() else None,
        )
        prc_prov = self.prc_prov_combo.currentData()
        if prc_prov == 'unknown':
            prc = ModelPricing(pricing_provenance='unknown')
        else:
            in_micros = parse_usd_per_million_to_micros(self.prc_in_edit.text(), field_label='Girdi fiyatı (USD/1M)')
            out_micros = parse_usd_per_million_to_micros(self.prc_out_edit.text(), field_label='Çıktı fiyatı (USD/1M)')
            prc = ModelPricing(
                pricing_provenance=prc_prov,
                currency='USD',
                input_per_million_micros=in_micros,
                output_per_million_micros=out_micros,
                cache_read_per_million_micros=(
                    self._existing.pricing.cache_read_per_million_micros if self._existing else None
                ),
                reasoning_per_million_micros=(
                    self._existing.pricing.reasoning_per_million_micros if self._existing else None
                ),
            )
        return caps, pol, prc

    def _update_admission_preview(self) -> None:
        try:
            caps, pol, prc = self.build_model_objects()
            raw_id = self.raw_model_id_edit.text().strip() or 'preview-model'
            avail = self.availability_combo.currentData() if self._existing else 'manual_unverified'
            preview_entry = ModelCatalogEntry(
                catalog_entry_id=self._existing.catalog_entry_id if self._existing else ('cat_' + '0' * 32),
                instance_id=self._instance.instance_id,
                account_id=self._account.account_id,
                raw_model_id=raw_id,
                display_name=(self.display_name_edit.text().strip() or raw_id)[:MAX_MODEL_DISPLAY_NAME_CHARS],
                discovery_source=self._existing.discovery_source if self._existing else 'manual_exact_id',
                availability_state=avail,
                discovery_generation=self._existing.discovery_generation if self._existing else 0,
                manual_override=True,
                enabled_for_roles=self.enabled_for_roles_check.isChecked(),
                capabilities=caps,
                policy_limits=pol,
                pricing=prc,
                first_observed_at_utc='2026-01-01T00:00:00Z',
                last_observed_at_utc=None,
            )
            adm = evaluate_production_run_admission(preview_entry, self._instance, self._account, safety_reserve_tokens=512)
            if adm.admissible:
                self.admission_preview_label.setText(
                    f'Üretim kabul önizlemesi: UYGUN (etkin bağlam={adm.effective_context_tokens}, '
                    f'çıktı={adm.effective_output_tokens}, girdi bütçesi={adm.effective_input_budget_tokens})'
                )
            else:
                test_adm = evaluate_connection_test_admission(
                    preview_entry, self._instance, self._account, safety_reserve_tokens=512
                )
                extra = (
                    ' (Yalnızca bağlantı testi için uygun; rol seçimine açmak için onay kutusunu işaretleyin.)'
                    if test_adm.admissible
                    else ''
                )
                self.admission_preview_label.setText(
                    'Üretim kabul önizlemesi: ENGELLİ — ' + ', '.join(adm.blocking_reasons) + extra
                )
        except Exception as exc:
            self.admission_preview_label.setText(f'Geçersiz alan kombinasyonu: {_sanitize_ui_error(exc)}')

    def set_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))


# ---------------------------------------------------------------------------
# Main Panel Embedded in ProviderAccountsWindow via register_provider_tab()
# ---------------------------------------------------------------------------


class ApiProviderManagementPanel(QWidget):
    """Vendor-neutral Dynamic OpenAI-Compatible API Provider management widget (Phase 1D)."""

    registryChanged = pyqtSignal()

    def __init__(
        self,
        parent=None,
        *,
        registry: ApiProviderRegistry | None = None,
        registry_dir: str | Path | None = None,
        secret_store: SecretStore | None = None,
        transport: HardenedApiTransport | None = None,
        state_db_paths_provider: Callable[[], Sequence[str | Path]] | None = None,
        transfer_grants_provider: Callable[[], dict[str, bool]] | None = None,
    ):
        super().__init__(parent)
        self.setObjectName('api_provider_management_panel')
        self._explicit_registry = registry
        self._explicit_registry_dir = Path(registry_dir) if registry_dir is not None else None
        self._explicit_secret_store = secret_store
        self._transport = transport
        self._state_db_paths_provider = state_db_paths_provider
        self._transfer_grants_provider = transfer_grants_provider

        self._locked = False
        self._closed = False
        self._snapshot: RegistrySnapshot | None = None
        self._selected_instance_id: str | None = None
        self._selected_account_id: str | None = None
        self._selected_catalog_entry_id: str | None = None

        self._discovery_seq = 0
        self._discovery_worker: ApiDiscoveryWorker | None = None
        self._test_seq = 0
        self._test_worker: ApiModelConnectionTestWorker | None = None
        self._last_test_result: dict[str, Any] | None = None
        self._last_status_message = 'Salt-okunur yerel görünüm hazır (0 ağ çağrısı, 0 keyring okuması).'

        self._build_ui()
        self.refresh_from_registry()

    # -- Registry / Guard Resolution (Never Reads Real Home When Isolated) --

    def get_registry(self, *, with_write_deps: bool = False) -> ApiProviderRegistry:
        if self._explicit_registry is not None:
            return self._explicit_registry
        reg_dir = self._explicit_registry_dir if self._explicit_registry_dir is not None else default_registry_dir()
        if not with_write_deps:
            return ApiProviderRegistry(directory=reg_dir)
        store = self._explicit_secret_store if self._explicit_secret_store is not None else default_secret_store()
        guard = build_authoritative_reference_guard(
            reg_dir,
            state_db_paths_provider=self._state_db_paths_provider,
        )
        return ApiProviderRegistry(directory=reg_dir, secret_store=store, reference_guard=guard)

    def set_registry_overrides(
        self,
        *,
        registry: ApiProviderRegistry | None = None,
        registry_dir: str | Path | None = None,
        secret_store: SecretStore | None = None,
        transport: HardenedApiTransport | None = None,
        state_db_paths_provider: Callable[[], Sequence[str | Path]] | None = None,
    ) -> None:
        """Test/host injection hook so offline tests never touch real OS keyring or user config."""
        if registry is not None:
            self._explicit_registry = registry
        if registry_dir is not None:
            self._explicit_registry_dir = Path(registry_dir)
        if secret_store is not None:
            self._explicit_secret_store = secret_store
        if transport is not None:
            self._transport = transport
        if state_db_paths_provider is not None:
            self._state_db_paths_provider = state_db_paths_provider
        self.refresh_from_registry()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        # 0. Header / Diagnostics Summary Card
        diag_card = QFrame()
        diag_card.setProperty('card', 'true')
        d_lay = QVBoxLayout(diag_card)
        d_lay.setContentsMargins(12, 10, 12, 10)
        d_lay.setSpacing(6)

        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(8)
        title = QLabel('Genel Dinamik API Sağlayıcıları (OpenAI-Uyumlu · Çoklu Hesap)')
        title.setProperty('role', 'title')
        title.setWordWrap(True)
        hdr_row.addWidget(title, 1)
        self.btn_reload_view = QPushButton('Görünümü yenile (0 çağrı)')
        self.btn_reload_view.setToolTip('Diskteki registry.json durumunu ağ veya keyring çağrısı yapmadan yeniden okur.')
        self.btn_reload_view.clicked.connect(self.refresh_from_registry)
        hdr_row.addWidget(self.btn_reload_view)
        d_lay.addLayout(hdr_row)

        self.diagnostics_summary_label = QLabel('')
        self.diagnostics_summary_label.setWordWrap(True)
        self.diagnostics_summary_label.setTextFormat(Qt.PlainText)
        self.diagnostics_summary_label.setProperty('role', 'subtitle')
        d_lay.addWidget(self.diagnostics_summary_label)

        self.reconcile_bar = QFrame()
        self.reconcile_bar.setProperty('banner', 'locked')
        rec_lay = QHBoxLayout(self.reconcile_bar)
        rec_lay.setContentsMargins(8, 6, 8, 6)
        self.reconcile_label = QLabel('')
        self.reconcile_label.setWordWrap(True)
        self.reconcile_label.setTextFormat(Qt.PlainText)
        self.btn_reconcile = QPushButton('Uzlaştırmayı Çalıştır…')
        self.btn_reconcile.clicked.connect(self._on_reconcile_journal)
        rec_lay.addWidget(self.reconcile_label, 1)
        rec_lay.addWidget(self.btn_reconcile)
        self.reconcile_bar.setVisible(False)
        d_lay.addWidget(self.reconcile_bar)
        root.addWidget(diag_card)

        # 1. Provider Instances Section
        inst_grp = QGroupBox('1. API Sağlayıcı Örnekleri (Provider Instances)')
        inst_lay = QVBoxLayout(inst_grp)
        inst_lay.setSpacing(8)

        inst_btns = QHBoxLayout()
        inst_btns.setSpacing(6)
        self.btn_add_provider = QPushButton('+ Sağlayıcı Ekle…')
        self.btn_add_provider.setObjectName('btn_api_add_provider')
        self.btn_add_provider.setProperty('variant', 'primary')
        self.btn_edit_provider = QPushButton('Düzenle…')
        self.btn_edit_provider.setObjectName('btn_api_edit_provider')
        self.btn_toggle_provider = QPushButton('Etkinleştir / Devre Dışı')
        self.btn_toggle_provider.setObjectName('btn_api_toggle_provider')
        self.btn_delete_provider = QPushButton('Sil…')
        self.btn_delete_provider.setObjectName('btn_api_delete_provider')
        self.btn_delete_provider.setProperty('variant', 'danger')
        for b in (self.btn_add_provider, self.btn_edit_provider, self.btn_toggle_provider, self.btn_delete_provider):
            inst_btns.addWidget(b)
        inst_btns.addStretch(1)
        inst_lay.addLayout(inst_btns)

        self.providers_table = QTableWidget(0, 5)
        self.providers_table.setObjectName('api_providers_table')
        self.providers_table.setHorizontalHeaderLabels(['Durum', 'Görünen Ad', 'Base URL', 'Ağ Politikası', 'Hesap'])
        self.providers_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.providers_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.providers_table.setSelectionMode(QTableWidget.SingleSelection)
        self.providers_table.setAlternatingRowColors(True)
        self.providers_table.verticalHeader().setVisible(False)
        self.providers_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.providers_table.horizontalHeader().setStretchLastSection(True)
        self.providers_table.setMinimumHeight(110)
        self.providers_table.setMaximumHeight(165)
        for col, w in enumerate((82, 165, 250, 120, 70)):
            self.providers_table.setColumnWidth(col, w)
        self.providers_table.itemSelectionChanged.connect(self._on_provider_selection_changed)
        inst_lay.addWidget(self.providers_table)
        root.addWidget(inst_grp)

        # 2. Accounts & API Keys Section
        acct_grp = QGroupBox('2. Seçili Sağlayıcıya Bağlı Hesaplar ve API Anahtarları (Maskeli · SecretStore)')
        acct_lay = QVBoxLayout(acct_grp)
        acct_lay.setSpacing(8)

        acct_btns_row1 = QHBoxLayout()
        acct_btns_row1.setSpacing(6)
        self.btn_add_account = QPushButton('+ Hesap / Anahtar Ekle…')
        self.btn_add_account.setObjectName('btn_api_add_account')
        self.btn_edit_account = QPushButton('Etiket / Durum…')
        self.btn_edit_account.setObjectName('btn_api_edit_account')
        self.btn_toggle_account = QPushButton('Etkinleştir / Devre Dışı')
        self.btn_toggle_account.setObjectName('btn_api_toggle_account')
        for b in (self.btn_add_account, self.btn_edit_account, self.btn_toggle_account):
            acct_btns_row1.addWidget(b)
        acct_btns_row1.addStretch(1)
        acct_lay.addLayout(acct_btns_row1)

        acct_btns_row2 = QHBoxLayout()
        acct_btns_row2.setSpacing(6)
        self.btn_rotate_secret = QPushButton('Anahtar Döndür / Yeniden Bağla…')
        self.btn_rotate_secret.setObjectName('btn_api_rotate_secret')
        self.btn_purge_retained = QPushButton('Eski Sürümü Temizle…')
        self.btn_purge_retained.setObjectName('btn_api_purge_retained')
        self.btn_delete_account = QPushButton('Hesabı Sil…')
        self.btn_delete_account.setObjectName('btn_api_delete_account')
        self.btn_delete_account.setProperty('variant', 'danger')
        for b in (self.btn_rotate_secret, self.btn_purge_retained, self.btn_delete_account):
            acct_btns_row2.addWidget(b)
        acct_btns_row2.addStretch(1)
        acct_lay.addLayout(acct_btns_row2)

        self.accounts_table = QTableWidget(0, 6)
        self.accounts_table.setObjectName('api_accounts_table')
        self.accounts_table.setHorizontalHeaderLabels([
            'Durum', 'Hesap Etiketi', 'Anahtar İpucu / Sürüm', 'Bağlama', 'Sağlık', 'Son Katalog',
        ])
        self.accounts_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.accounts_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.accounts_table.setSelectionMode(QTableWidget.SingleSelection)
        self.accounts_table.setAlternatingRowColors(True)
        self.accounts_table.verticalHeader().setVisible(False)
        self.accounts_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.accounts_table.horizontalHeader().setStretchLastSection(True)
        self.accounts_table.setMinimumHeight(100)
        self.accounts_table.setMaximumHeight(150)
        for col, w in enumerate((76, 145, 140, 100, 95, 130)):
            self.accounts_table.setColumnWidth(col, w)
        self.accounts_table.itemSelectionChanged.connect(self._on_account_selection_changed)
        acct_lay.addWidget(self.accounts_table)
        root.addWidget(acct_grp)

        # 3. Account-Scoped Model Catalog Section
        cat_grp = QGroupBox('3. Hesaba Bağlı Model Kataloğu (Açık Keşif · Manuel Tam Model ID · Yetenekler)')
        cat_lay = QVBoxLayout(cat_grp)
        cat_lay.setSpacing(8)

        cat_btns1 = QHBoxLayout()
        cat_btns1.setSpacing(6)
        self.btn_discover_models = QPushButton('Modelleri Keşfet / Yenile (GET /models)')
        self.btn_discover_models.setObjectName('btn_api_discover_models')
        self.btn_cancel_discovery = QPushButton('Keşfi İptal Et')
        self.btn_cancel_discovery.setObjectName('btn_api_cancel_discovery')
        self.btn_cancel_discovery.setEnabled(False)
        self.btn_test_model = QPushButton('Seçili Modeli Test Et')
        self.btn_test_model.setObjectName('btn_api_test_model')
        for b in (self.btn_discover_models, self.btn_cancel_discovery, self.btn_test_model):
            cat_btns1.addWidget(b)
        cat_btns1.addStretch(1)
        cat_lay.addLayout(cat_btns1)

        cat_btns2 = QHBoxLayout()
        cat_btns2.setSpacing(6)
        self.btn_add_manual_model = QPushButton('+ Manuel Model ID…')
        self.btn_add_manual_model.setObjectName('btn_api_add_manual_model')
        self.btn_edit_model = QPushButton('Yetenek & Parametreler…')
        self.btn_edit_model.setObjectName('btn_api_edit_model')
        self.btn_toggle_model = QPushButton('Rolde Etkin / Kapalı')
        self.btn_toggle_model.setObjectName('btn_api_toggle_model')
        self.btn_delete_model = QPushButton('Modeli Sil…')
        self.btn_delete_model.setObjectName('btn_api_delete_model')
        self.btn_delete_model.setProperty('variant', 'danger')
        for b in (self.btn_add_manual_model, self.btn_edit_model, self.btn_toggle_model, self.btn_delete_model):
            cat_btns2.addWidget(b)
        cat_btns2.addStretch(1)
        cat_lay.addLayout(cat_btns2)

        self.model_filter_edit = QLineEdit()
        self.model_filter_edit.setPlaceholderText('Katalogda ara / filtrele (yerel, ağ çağrısı yapmaz)…')
        self.model_filter_edit.textChanged.connect(self._render_catalog_table)
        cat_lay.addWidget(self.model_filter_edit)

        self.models_table = QTableWidget(0, 6)
        self.models_table.setObjectName('api_models_table')
        self.models_table.setHorizontalHeaderLabels([
            'Rolde', 'Tam Model ID', 'Kaynak / Durum', 'Bağlam / Çıktı', 'Şema / Thinking', 'Kabul / Engel',
        ])
        self.models_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.models_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.models_table.setSelectionMode(QTableWidget.SingleSelection)
        self.models_table.setAlternatingRowColors(True)
        self.models_table.verticalHeader().setVisible(False)
        self.models_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.models_table.horizontalHeader().setStretchLastSection(True)
        self.models_table.setMinimumHeight(130)
        self.models_table.setMaximumHeight(210)
        for col, w in enumerate((56, 175, 115, 100, 115, 150)):
            self.models_table.setColumnWidth(col, w)
        self.models_table.itemSelectionChanged.connect(self._on_model_selection_changed)
        cat_lay.addWidget(self.models_table)
        root.addWidget(cat_grp)

        # 4. Status / Operation Feedback Line (Strictly Redacted)
        self.status_frame = QFrame()
        self.status_frame.setProperty('banner', 'info')
        st_lay = QHBoxLayout(self.status_frame)
        st_lay.setContentsMargins(10, 6, 10, 6)
        self.status_label = QLabel(self._last_status_message)
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.PlainText)
        st_lay.addWidget(self.status_label, 1)
        root.addWidget(self.status_frame)

        # Connect action buttons
        self.btn_add_provider.clicked.connect(self._on_add_provider)
        self.btn_edit_provider.clicked.connect(self._on_edit_provider)
        self.btn_toggle_provider.clicked.connect(self._on_toggle_provider)
        self.btn_delete_provider.clicked.connect(self._on_delete_provider)

        self.btn_add_account.clicked.connect(self._on_add_account)
        self.btn_edit_account.clicked.connect(self._on_edit_account)
        self.btn_toggle_account.clicked.connect(self._on_toggle_account)
        self.btn_rotate_secret.clicked.connect(self._on_rotate_secret)
        self.btn_purge_retained.clicked.connect(self._on_purge_retained)
        self.btn_delete_account.clicked.connect(self._on_delete_account)

        self.btn_discover_models.clicked.connect(self._on_discover_models)
        self.btn_cancel_discovery.clicked.connect(self.cancel_active_discovery)
        self.btn_test_model.clicked.connect(self._on_test_model)
        self.btn_add_manual_model.clicked.connect(self._on_add_manual_model)
        self.btn_edit_model.clicked.connect(self._on_edit_model)
        self.btn_toggle_model.clicked.connect(self._on_toggle_model)
        self.btn_delete_model.clicked.connect(self._on_delete_model)

    # -- Status Banner & Locking --

    def _set_status(self, kind: str, message: str) -> None:
        safe = redact_text(str(message or ''))[:400]
        self._last_status_message = safe
        self.status_frame.setProperty('banner', kind)
        self.status_frame.style().unpolish(self.status_frame)
        self.status_frame.style().polish(self.status_frame)
        self.status_label.setText(safe)

    def set_locked(self, locked: bool) -> None:
        self._locked = bool(locked)
        if self._locked:
            self.cancel_pending_requests(silent=True)
        else:
            self._update_button_states()

    def pending_workers(self) -> tuple[QThread, ...]:
        return tuple(w for w in (self._discovery_worker, self._test_worker) if _worker_active(w))

    def cancel_pending_requests(self, *, silent: bool = False) -> None:
        """Fence both request types, keeping the panel and its selection reusable."""
        discovering = self.cancel_active_discovery(silent=True)
        self._test_seq += 1
        testing = _worker_active(self._test_worker)
        if testing:
            self._test_worker.request_cancel()
        if not silent and (discovering or testing):
            self._set_status('locked', 'Çalışma alanı kapatıldı. Bekleyen API sonuçları yoksayılacak.')

    def shutdown(self) -> None:
        self._closed = True
        self.cancel_pending_requests(silent=True)

    # -- Read-Only Refresh (0 Network / 0 Keyring) --

    def refresh_from_registry(self) -> None:
        """Reload immutable snapshot & read-only diagnostics from disk (zero network, zero keyring)."""
        try:
            reg = self.get_registry(with_write_deps=False)
            snap = reg.load_snapshot()
            diag = inspect_api_provider_diagnostics(reg)
        except Exception as exc:
            self._snapshot = None
            self.diagnostics_summary_label.setText(
                f'Kayıt okunamadı (fail-closed): {_sanitize_ui_error(exc)}'
            )
            self._set_status('error', f'API sağlayıcı kaydı okunamadı: {_sanitize_ui_error(exc)}')
            self.providers_table.setRowCount(0)
            self.accounts_table.setRowCount(0)
            self.models_table.setRowCount(0)
            self._update_button_states()
            return

        self._snapshot = snap
        rec = diag['reconciliation']
        self.diagnostics_summary_label.setText(
            f"Revizyon: r{diag['registry_revision']} · Sağlayıcı: {diag['instances_enabled']}/{diag['instances_total']} etkin · "
            f"Hesap: {diag['accounts_enabled']}/{diag['accounts_total']} etkin · "
            f"Katalog: {diag['admissible_role_models']}/{diag['catalog_total']} rol seçimine uygun"
            + (f" · Yeniden bağlama bekleyen: {len(diag['rebind_required_accounts'])}" if diag['rebind_required_accounts'] else '')
            + (f" · Kapasite çakışması: {len(diag['policy_exceeds_remote_capacity_models'])}" if diag['policy_exceeds_remote_capacity_models'] else '')
            + (f" · Kısmi katalog: {len(diag['incomplete_catalog_accounts'])}" if diag['incomplete_catalog_accounts'] else '')
        )
        if not rec['all_clean']:
            self.reconcile_label.setText(
                f"Bekleyen uzlaştırma günlüğü ({rec['pending_count']} kayıt · belirsiz={rec['uncertain_count']}): {rec['operator_summary']}"
            )
            self.reconcile_bar.setVisible(True)
        else:
            self.reconcile_bar.setVisible(False)

        self._render_providers_table()
        self._render_accounts_table()
        self._render_catalog_table()
        self._update_button_states()

    def _current_instance(self) -> ProviderInstance | None:
        if self._snapshot is None or not self._selected_instance_id:
            return None
        return self._snapshot.get_instance(self._selected_instance_id)

    def _current_account(self) -> ProviderAccount | None:
        if self._snapshot is None or not self._selected_account_id:
            return None
        acct = self._snapshot.get_account(self._selected_account_id)
        if acct is not None and acct.instance_id == self._selected_instance_id:
            return acct
        return None

    def _current_model_entry(self) -> ModelCatalogEntry | None:
        if self._snapshot is None or not self._selected_catalog_entry_id:
            return None
        entry = self._snapshot.get_catalog_entry(self._selected_catalog_entry_id)
        if (
            entry is not None
            and entry.instance_id == self._selected_instance_id
            and entry.account_id == self._selected_account_id
        ):
            return entry
        return None

    def _render_providers_table(self) -> None:
        snap = self._snapshot
        self.providers_table.blockSignals(True)
        self.providers_table.setRowCount(0)
        if snap is None:
            self.providers_table.blockSignals(False)
            return
        sel_row = -1
        for idx, inst in enumerate(snap.instances):
            self.providers_table.insertRow(idx)
            accts = snap.accounts_for_instance(inst.instance_id)
            st_txt = 'Etkin' if inst.enabled else 'Devre Dışı'
            pol_txt = (
                f'Yerel HTTP ({inst.network_policy.local_access_scope})'
                if inst.network_policy.local_http_opt_in
                else 'HTTPS Zorunlu'
            )
            vals = (st_txt, inst.display_name, inst.base_url, pol_txt, f'{len(accts)} hesap')
            for col, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                item.setToolTip(f'{inst.display_name} ({inst.instance_id})\n{inst.base_url}\n{pol_txt}')
                if col == 0:
                    item.setData(Qt.UserRole, inst.instance_id)
                self.providers_table.setItem(idx, col, item)
            if inst.instance_id == self._selected_instance_id:
                sel_row = idx
        if sel_row < 0 and snap.instances:
            sel_row = 0
            self._selected_instance_id = snap.instances[0].instance_id
        elif not snap.instances:
            self._selected_instance_id = None
        if sel_row >= 0:
            self.providers_table.selectRow(sel_row)
        self.providers_table.blockSignals(False)

    def _render_accounts_table(self) -> None:
        snap = self._snapshot
        inst = self._current_instance()
        self.accounts_table.blockSignals(True)
        self.accounts_table.setRowCount(0)
        if snap is None or inst is None:
            self._selected_account_id = None
            self.accounts_table.blockSignals(False)
            return
        accts = snap.accounts_for_instance(inst.instance_id)
        sel_row = -1
        for idx, acct in enumerate(accts):
            self.accounts_table.insertRow(idx)
            st_txt = ('Etkin ★' if acct.is_default_for_instance else 'Etkin') if acct.enabled else 'Devre Dışı'
            ret_n = len(acct.retained_secret_refs)
            hint_txt = f'{acct.secret_ref.masked_hint} (v{acct.secret_ref.version})' + (f' +{ret_n} eski' if ret_n else '')
            bind_txt = 'Bağlı' if acct.binding_state == 'bound' else 'YENİDEN BAĞLA'
            health_txt = acct.health_status.state
            ref = acct.catalog_refresh_state
            if ref.last_error_code:
                cat_txt = f'Hata: {ref.last_error_code}'
            elif ref.last_success_at_utc:
                part_bit = ' (kısmi!)' if ref.last_catalog_complete is False else ''
                cat_txt = f'g{ref.last_generation}{part_bit}'
            else:
                cat_txt = 'Henüz taranmadı'
            vals = (st_txt, acct.display_label, hint_txt, bind_txt, health_txt, cat_txt)
            tip = (
                f'{acct.display_label} ({acct.account_id})\n'
                f'Anahtar referansı: {acct.secret_ref.secret_id}:v{acct.secret_ref.version} ({acct.secret_ref.masked_hint})\n'
                f'Saklı sürümler: {ret_n} · Bağlama: {acct.binding_state} · Sağlık: {health_txt}'
            )
            for col, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                item.setToolTip(tip)
                if col == 0:
                    item.setData(Qt.UserRole, acct.account_id)
                self.accounts_table.setItem(idx, col, item)
            if acct.account_id == self._selected_account_id:
                sel_row = idx
        if sel_row < 0 and accts:
            sel_row = 0
            self._selected_account_id = accts[0].account_id
        elif not accts:
            self._selected_account_id = None
        if sel_row >= 0:
            self.accounts_table.selectRow(sel_row)
        self.accounts_table.blockSignals(False)

    def _render_catalog_table(self) -> None:
        snap = self._snapshot
        inst = self._current_instance()
        acct = self._current_account()
        self.models_table.blockSignals(True)
        self.models_table.setRowCount(0)
        if snap is None or inst is None or acct is None:
            self._selected_catalog_entry_id = None
            self.models_table.blockSignals(False)
            return
        flt = self.model_filter_edit.text().strip().lower()
        entries = snap.catalog_for_account(inst.instance_id, acct.account_id)
        visible_entries = [
            e for e in entries
            if not flt or flt in e.raw_model_id.lower() or flt in e.display_name.lower()
        ]
        sel_row = -1
        for idx, entry in enumerate(visible_entries):
            self.models_table.insertRow(idx)
            adm = evaluate_production_run_admission(entry, inst, acct, safety_reserve_tokens=512)
            role_txt = 'AÇIK' if entry.enabled_for_roles else 'Kapalı'
            src_txt = ('/models' if entry.discovery_source == 'remote_models_endpoint' else 'Manuel') + f' · {entry.availability_state}'
            ctx_s = str(adm.effective_context_tokens) if adm.effective_context_tokens is not None else '?'
            out_s = str(adm.effective_output_tokens) if adm.effective_output_tokens is not None else '?'
            cap_txt = f'{ctx_s} / {out_s}'
            so_s = entry.capabilities.structured_output_mode or 'bilinmiyor'
            rs_s = entry.capabilities.reasoning_mode or 'kapalı'
            mode_txt = f'{so_s} · {rs_s}'
            if adm.admissible:
                adm_txt = 'HAZIR'
                if adm.warnings:
                    adm_txt += f' ({len(adm.warnings)} uyarı)'
            else:
                test_adm = evaluate_connection_test_admission(entry, inst, acct, safety_reserve_tokens=512)
                if test_adm.admissible:
                    adm_txt = 'ENGELLİ: ' + ', '.join(adm.blocking_reasons[:2]) + ' (test edilebilir)'
                else:
                    adm_txt = 'ENGELLİ: ' + ', '.join(adm.blocking_reasons[:2])
            if entry.pricing.pricing_provenance != 'unknown' and entry.pricing.input_per_million_micros is not None:
                prc_tip = (
                    f"{entry.pricing.pricing_provenance} ("
                    f"girdi={format_micros_to_usd_per_million(entry.pricing.input_per_million_micros)} USD/1M, "
                    f"çıktı={format_micros_to_usd_per_million(entry.pricing.output_per_million_micros)} USD/1M)"
                )
            else:
                prc_tip = entry.pricing.pricing_provenance
            vals = (role_txt, entry.raw_model_id, src_txt, cap_txt, mode_txt, adm_txt)
            tip = (
                f'Model ID: {entry.raw_model_id} ({entry.catalog_entry_id})\n'
                f'Görünen ad: {entry.display_name}\n'
                f'Kaynak: {entry.discovery_source} · Durum: {entry.availability_state} · Politika uyumu: {entry.policy_compatibility_state}\n'
                f'Bağlam: {entry.capabilities.context_window_tokens} ({entry.capabilities.context_window_provenance}) · '
                f'Çıktı: {entry.capabilities.max_output_tokens} ({entry.capabilities.max_output_provenance})\n'
                f'Şema: {entry.capabilities.structured_output_mode} ({entry.capabilities.structured_output_provenance})\n'
                f'Reasoning: {entry.capabilities.reasoning_mode} ({entry.capabilities.reasoning_provenance}) '
                f'efforts={list(entry.capabilities.reasoning_allowed_efforts)}\n'
                f'Fiyat: {prc_tip}\n'
                + ('Kabul: UYGUN' if adm.admissible else 'Engeller: ' + ', '.join(adm.blocking_reasons))
            )
            for col, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                item.setToolTip(tip)
                if col == 0:
                    item.setData(Qt.UserRole, entry.catalog_entry_id)
                self.models_table.setItem(idx, col, item)
            if entry.catalog_entry_id == self._selected_catalog_entry_id:
                sel_row = idx
        if sel_row < 0 and visible_entries:
            sel_row = 0
            self._selected_catalog_entry_id = visible_entries[0].catalog_entry_id
        elif not visible_entries:
            self._selected_catalog_entry_id = None
        if sel_row >= 0:
            self.models_table.selectRow(sel_row)
        self.models_table.blockSignals(False)

    def _on_provider_selection_changed(self) -> None:
        row = self.providers_table.currentRow()
        item = self.providers_table.item(row, 0) if row >= 0 else None
        new_id = item.data(Qt.UserRole) if item is not None else None
        if new_id != self._selected_instance_id:
            self._selected_instance_id = new_id
            self._selected_account_id = None
            self._selected_catalog_entry_id = None
            # Switching provider invalidates any in-flight discovery from being applied to UI view
            self._render_accounts_table()
            self._render_catalog_table()
        self._update_button_states()

    def _on_account_selection_changed(self) -> None:
        row = self.accounts_table.currentRow()
        item = self.accounts_table.item(row, 0) if row >= 0 else None
        new_id = item.data(Qt.UserRole) if item is not None else None
        if new_id != self._selected_account_id:
            self._selected_account_id = new_id
            self._selected_catalog_entry_id = None
            self._render_catalog_table()
        self._update_button_states()

    def _on_model_selection_changed(self) -> None:
        row = self.models_table.currentRow()
        item = self.models_table.item(row, 0) if row >= 0 else None
        self._selected_catalog_entry_id = item.data(Qt.UserRole) if item is not None else None
        self._update_button_states()

    def _update_button_states(self) -> None:
        editable = not self._locked and not self._closed
        inst = self._current_instance()
        acct = self._current_account()
        entry = self._current_model_entry()
        disc_busy = _worker_active(self._discovery_worker)
        test_busy = _worker_active(self._test_worker)

        self.btn_add_provider.setEnabled(editable)
        self.btn_edit_provider.setEnabled(editable and inst is not None)
        self.btn_toggle_provider.setEnabled(editable and inst is not None)
        self.btn_delete_provider.setEnabled(editable and inst is not None)
        if inst is not None:
            self.btn_toggle_provider.setText('Devre Dışı Bırak' if inst.enabled else 'Etkinleştir')

        self.btn_add_account.setEnabled(editable and inst is not None)
        self.btn_edit_account.setEnabled(editable and acct is not None)
        self.btn_toggle_account.setEnabled(editable and acct is not None)
        self.btn_rotate_secret.setEnabled(editable and acct is not None)
        self.btn_purge_retained.setEnabled(editable and acct is not None and bool(acct.retained_secret_refs))
        self.btn_delete_account.setEnabled(editable and acct is not None)
        if acct is not None:
            self.btn_toggle_account.setText('Hesabı Devre Dışı Bırak' if acct.enabled else 'Hesabı Etkinleştir')

        can_discover = editable and inst is not None and acct is not None and acct.binding_state == 'bound' and not disc_busy
        self.btn_discover_models.setEnabled(can_discover)
        self.btn_cancel_discovery.setEnabled(disc_busy and editable)
        self.btn_test_model.setEnabled(editable and inst is not None and acct is not None and entry is not None and not test_busy)
        self.btn_add_manual_model.setEnabled(editable and inst is not None and acct is not None)
        self.btn_edit_model.setEnabled(editable and entry is not None)
        self.btn_toggle_model.setEnabled(editable and entry is not None)
        self.btn_delete_model.setEnabled(editable and entry is not None)
        if entry is not None:
            self.btn_toggle_model.setText('Rolden Kapat' if entry.enabled_for_roles else 'Rolde Etkinleştir')
        self.btn_reconcile.setEnabled(editable)

    def _emit_after_commit(self, status_kind: str, message: str) -> None:
        self.refresh_from_registry()
        self._set_status(status_kind, message)
        self.registryChanged.emit()

    # -- Provider Instance CRUD --

    def _on_add_provider(self) -> None:
        if self._locked:
            return
        dlg = ProviderInstanceDialog(self)
        while dlg.exec_() == QDialog.Accepted:
            try:
                payload = dlg.build_payload()
                reg = self.get_registry(with_write_deps=True)
                inst, _snap = reg.create_provider_instance(
                    display_name=payload['display_name'],
                    base_url=payload['base_url'],
                    protocol=payload['protocol'],
                    endpoint_paths=payload['endpoint_paths'],
                    network_policy=payload['network_policy'],
                    enabled=payload['enabled'],
                    notes=payload['notes'],
                )
                self._selected_instance_id = inst.instance_id
                self._selected_account_id = None
                self._selected_catalog_entry_id = None
                self._emit_after_commit('ok', f"Sağlayıcı eklendi: {inst.display_name} ({inst.base_url}).")
                return
            except (RegistryError, UrlPolicyError, ValueError, TypeError) as exc:
                dlg.set_error(_sanitize_ui_error(exc))

    def _on_edit_provider(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        if inst is None:
            return
        dlg = ProviderInstanceDialog(self, instance=inst)
        while dlg.exec_() == QDialog.Accepted:
            try:
                payload = dlg.build_payload()
                reg = self.get_registry(with_write_deps=True)
                allow_rebind = bool(payload['allow_rebind_invalidation'])
                updated, _snap = reg.update_provider_instance(
                    inst.instance_id,
                    display_name=payload['display_name'],
                    base_url=payload['base_url'],
                    endpoint_paths=payload['endpoint_paths'],
                    network_policy=payload['network_policy'],
                    enabled=payload['enabled'],
                    notes=payload['notes'],
                    allow_origin_change_invalidating_bindings=allow_rebind,
                    allow_endpoint_change_invalidating_bindings=allow_rebind,
                    expected_revision=self._snapshot.revision if self._snapshot else None,
                )
                self._emit_after_commit('ok', f"Sağlayıcı güncellendi: {updated.display_name} ({updated.base_url}).")
                return
            except (RegistryError, UrlPolicyError, ValueError, TypeError) as exc:
                dlg.set_error(_sanitize_ui_error(exc))

    def _on_toggle_provider(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        if inst is None:
            return
        new_enabled = not inst.enabled
        if not new_enabled:
            ans = QMessageBox.question(
                self,
                'Sağlayıcıyı Devre Dışı Bırak',
                f"'{inst.display_name}' sağlayıcısını devre dışı bırakmak istediğinize emin misiniz?\n\n"
                'Bu sağlayıcıya sabitlenmiş duraklatılmış görevler sonraki gönderimde fail-closed duracaktır '
                '(devam için rol modelini yeniden atamanız gerekir).',
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return
        try:
            reg = self.get_registry(with_write_deps=True)
            updated, _snap = reg.update_provider_instance(
                inst.instance_id,
                enabled=new_enabled,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._emit_after_commit(
                'ok',
                f"Sağlayıcı {'etkinleştirildi' if updated.enabled else 'devre dışı bırakıldı'}: {updated.display_name}.",
            )
        except Exception as exc:
            self._set_status('error', f'Sağlayıcı durumu değiştirilemedi: {_sanitize_ui_error(exc)}')

    def _on_delete_provider(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        if inst is None:
            return
        accts = self._snapshot.accounts_for_instance(inst.instance_id) if self._snapshot else ()
        ans = QMessageBox.warning(
            self,
            'Sağlayıcıyı Kalıcı Olarak Sil',
            f"'{inst.display_name}' ({inst.base_url}) sağlayıcısını, bağlı {len(accts)} hesabını, "
            'model kataloğunu ve SecretStore sırlarını kalıcı olarak silmek istediğinize emin misiniz?\n\n'
            'Not: Aktif veya duraklatılmış bir görev bu sağlayıcıya referans veriyorsa SqliteSecretReferenceGuard silmeyi engelleyecektir.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            outcome, _snap = reg.delete_provider_instance(
                inst.instance_id,
                purge_secrets=True,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._selected_instance_id = None
            self._selected_account_id = None
            self._selected_catalog_entry_id = None
            self._emit_after_commit(
                'ok' if outcome.status == 'purged' else 'locked',
                f"Sağlayıcı silindi: {inst.display_name} (sır temizliği: {outcome.status}).",
            )
        except RegistryActiveReferenceError as exc:
            runs = ', '.join(exc.active_run_ids or exc.retained_run_ids) or '(doğrulanamadı / fail-closed)'
            self._set_status(
                'error',
                f'Silme engellendi ({exc.code}): Bu sağlayıcı aktif/kayıtlı görevlerde kullanılıyor: {runs}',
            )
        except Exception as exc:
            self._set_status('error', f'Sağlayıcı silinemedi: {_sanitize_ui_error(exc)}')

    # -- Account & Secret Lifecycle --

    def _on_add_account(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        if inst is None:
            return
        dlg = ProviderAccountDialog(self, instance=inst)
        try:
            while dlg.exec_() == QDialog.Accepted:
                raw_secret = dlg.secret_edit.text()
                try:
                    reg = self.get_registry(with_write_deps=True)
                    acct, _snap = reg.create_account(
                        instance_id=inst.instance_id,
                        display_label=dlg.label_edit.text().strip(),
                        raw_secret=raw_secret,
                        enabled=dlg.enabled_check.isChecked(),
                        is_default_for_instance=dlg.default_check.isChecked(),
                        expected_revision=self._snapshot.revision if self._snapshot else None,
                    )
                    dlg.clear_secret_input()
                    self._selected_account_id = acct.account_id
                    self._selected_catalog_entry_id = None
                    self._emit_after_commit(
                        'ok',
                        f"Hesap eklendi: {acct.display_label} ({acct.secret_ref.masked_hint}, v{acct.secret_ref.version}).",
                    )
                    return
                except (RegistryError, SecretStoreError, ValueError, TypeError) as exc:
                    dlg.set_error(_sanitize_ui_error(exc, known_secrets=(raw_secret,) if raw_secret else ()))
        finally:
            dlg.clear_secret_input()

    def _on_edit_account(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        acct = self._current_account()
        if inst is None or acct is None:
            return
        dlg = ProviderAccountDialog(self, instance=inst, account=acct)
        while dlg.exec_() == QDialog.Accepted:
            try:
                reg = self.get_registry(with_write_deps=True)
                updated, _snap = reg.update_account_metadata(
                    acct.account_id,
                    display_label=dlg.label_edit.text().strip(),
                    enabled=dlg.enabled_check.isChecked(),
                    is_default_for_instance=dlg.default_check.isChecked(),
                    expected_revision=self._snapshot.revision if self._snapshot else None,
                )
                self._emit_after_commit('ok', f'Hesap güncellendi: {updated.display_label}.')
                return
            except (RegistryError, ValueError, TypeError) as exc:
                dlg.set_error(_sanitize_ui_error(exc))

    def _on_toggle_account(self) -> None:
        if self._locked:
            return
        acct = self._current_account()
        if acct is None:
            return
        new_enabled = not acct.enabled
        if not new_enabled:
            ans = QMessageBox.question(
                self,
                'Hesabı Devre Dışı Bırak',
                f"'{acct.display_label}' hesabını devre dışı bırakmak istediğinize emin misiniz?\n\n"
                'Bu hesaba sabitlenmiş görevler sonraki çağrıda fail-closed engellenecektir.',
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return
        try:
            reg = self.get_registry(with_write_deps=True)
            updated, _snap = reg.update_account_metadata(
                acct.account_id,
                enabled=new_enabled,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._emit_after_commit(
                'ok',
                f"Hesap {'etkinleştirildi' if updated.enabled else 'devre dışı bırakıldı'}: {updated.display_label}.",
            )
        except Exception as exc:
            self._set_status('error', f'Hesap durumu değiştirilemedi: {_sanitize_ui_error(exc)}')

    def _on_rotate_secret(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        acct = self._current_account()
        if inst is None or acct is None:
            return
        dlg = RotateSecretDialog(self, instance=inst, account=acct)
        try:
            while dlg.exec_() == QDialog.Accepted:
                new_secret = dlg.new_secret_edit.text()
                try:
                    reg = self.get_registry(with_write_deps=True)
                    updated, _snap = reg.rotate_account_secret(
                        acct.account_id,
                        new_raw_secret=new_secret,
                        allow_origin_rebind=dlg.allow_origin_rebind.isChecked(),
                        allow_endpoint_rebind=dlg.allow_endpoint_rebind.isChecked(),
                        enable_after_rebind=dlg.enable_after_rebind.isChecked(),
                        expected_revision=self._snapshot.revision if self._snapshot else None,
                    )
                    dlg.clear_secret_input()
                    self._emit_after_commit(
                        'ok',
                        f"Anahtar döndürüldü: {updated.display_label} -> {updated.secret_ref.masked_hint} "
                        f"(v{updated.secret_ref.version}; eski sürüm aktif görevler için saklandı).",
                    )
                    return
                except (RegistryError, SecretStoreError, ValueError, TypeError) as exc:
                    dlg.set_error(_sanitize_ui_error(exc, known_secrets=(new_secret,) if new_secret else ()))
        finally:
            dlg.clear_secret_input()

    def _on_purge_retained(self) -> None:
        if self._locked:
            return
        acct = self._current_account()
        if acct is None or not acct.retained_secret_refs:
            return
        target_ref = acct.retained_secret_refs[0]
        ans = QMessageBox.warning(
            self,
            'Saklı Eski Anahtar Sürümünü Temizle',
            f"'{acct.display_label}' hesabındaki eski anahtar sürümünü ({target_ref.masked_hint}, v{target_ref.version}) "
            'SecretStore üzerinden kalıcı olarak silmek istediğinize emin misiniz?\n\n'
            'Aktif veya duraklatılmış bir görev bu sürüme sabitliyse silme işlemi engellenecektir.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            outcome, _snap = reg.purge_retained_secret_version(
                acct.account_id,
                secret_id=target_ref.secret_id,
                version=target_ref.version,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._emit_after_commit(
                'ok' if outcome.status == 'purged' else 'locked',
                f"Saklı sürüm v{target_ref.version} temizlendi ({outcome.status}).",
            )
        except RegistryActiveReferenceError as exc:
            runs = ', '.join(exc.active_run_ids or exc.retained_run_ids) or '(doğrulanamadı / fail-closed)'
            self._set_status(
                'error',
                f'Temizleme engellendi ({exc.code}): Saklı anahtar sürümü kullanımda: {runs}',
            )
        except Exception as exc:
            self._set_status('error', f'Saklı sürüm temizlenemedi: {_sanitize_ui_error(exc)}')

    def _on_delete_account(self) -> None:
        if self._locked:
            return
        acct = self._current_account()
        if acct is None:
            return
        ans = QMessageBox.warning(
            self,
            'Hesabı Kalıcı Olarak Sil',
            f"'{acct.display_label}' hesabını, hesaba bağlı model kataloğunu ve SecretStore anahtarlarını "
            'kalıcı olarak silmek istediğinize emin misiniz?\n\n'
            'Aktif veya duraklatılmış bir görev bu hesabı kullanıyorsa silme işlemi fail-closed engellenecektir.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            outcome, _snap = reg.delete_account(
                acct.account_id,
                purge_secrets=True,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._selected_account_id = None
            self._selected_catalog_entry_id = None
            self._emit_after_commit(
                'ok' if outcome.status == 'purged' else 'locked',
                f"Hesap silindi: {acct.display_label} (sır temizliği: {outcome.status}).",
            )
        except RegistryActiveReferenceError as exc:
            runs = ', '.join(exc.active_run_ids or exc.retained_run_ids) or '(doğrulanamadı / fail-closed)'
            self._set_status(
                'error',
                f'Hesap silme engellendi ({exc.code}): Aktif/kayıtlı görev referansı: {runs}',
            )
        except Exception as exc:
            self._set_status('error', f'Hesap silinemedi: {_sanitize_ui_error(exc)}')

    # -- Model Catalog CRUD & Explicit Async Discovery / Test --

    def _on_add_manual_model(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        acct = self._current_account()
        if inst is None or acct is None:
            return
        dlg = ApiModelDialog(self, instance=inst, account=acct, entry=None)
        while dlg.exec_() == QDialog.Accepted:
            try:
                caps, pol, prc = dlg.build_model_objects()
                raw_id = dlg.raw_model_id_edit.text().strip()
                disp = dlg.display_name_edit.text().strip() or None
                reg = self.get_registry(with_write_deps=True)
                entry, _snap = reg.add_manual_model(
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id=raw_id,
                    display_name=disp,
                    enabled_for_roles=dlg.enabled_for_roles_check.isChecked(),
                    capabilities=caps,
                    policy_limits=pol,
                    pricing=prc,
                    expected_revision=self._snapshot.revision if self._snapshot else None,
                )
                self._selected_catalog_entry_id = entry.catalog_entry_id
                self._emit_after_commit('ok', f'Manuel model eklendi: {entry.raw_model_id}.')
                return
            except (RegistryError, ValueError, TypeError) as exc:
                dlg.set_error(_sanitize_ui_error(exc))

    def _on_edit_model(self) -> None:
        if self._locked:
            return
        inst = self._current_instance()
        acct = self._current_account()
        entry = self._current_model_entry()
        if inst is None or acct is None or entry is None:
            return
        dlg = ApiModelDialog(self, instance=inst, account=acct, entry=entry)
        while dlg.exec_() == QDialog.Accepted:
            try:
                caps, pol, prc = dlg.build_model_objects()
                disp = dlg.display_name_edit.text().strip() or entry.raw_model_id
                avail = dlg.availability_combo.currentData()
                reg = self.get_registry(with_write_deps=True)
                updated, _snap = reg.update_catalog_entry(
                    entry.catalog_entry_id,
                    display_name=disp,
                    enabled_for_roles=dlg.enabled_for_roles_check.isChecked(),
                    availability_state=avail,
                    capabilities=caps,
                    policy_limits=pol,
                    pricing=prc,
                    expected_revision=self._snapshot.revision if self._snapshot else None,
                )
                self._selected_catalog_entry_id = updated.catalog_entry_id
                self._emit_after_commit('ok', f'Model güncellendi: {updated.raw_model_id}.')
                return
            except (RegistryError, ValueError, TypeError) as exc:
                dlg.set_error(_sanitize_ui_error(exc))

    def _on_toggle_model(self) -> None:
        if self._locked:
            return
        entry = self._current_model_entry()
        if entry is None:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            updated, _snap = reg.update_catalog_entry(
                entry.catalog_entry_id,
                enabled_for_roles=not entry.enabled_for_roles,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._emit_after_commit(
                'ok',
                f"Model rol seçicilerde {'etkinleştirildi' if updated.enabled_for_roles else 'kapatıldı'}: {updated.raw_model_id}.",
            )
        except Exception as exc:
            self._set_status('error', f'Model durumu değiştirilemedi: {_sanitize_ui_error(exc)}')

    def _on_delete_model(self) -> None:
        if self._locked:
            return
        entry = self._current_model_entry()
        if entry is None:
            return
        ans = QMessageBox.warning(
            self,
            'Katalog Modelini Sil',
            f"'{entry.raw_model_id}' modelini hesap kataloğundan kalıcı olarak silmek istediğinize emin misiniz?\n\n"
            'Bu modele sabitlenmiş duraklatılmış görevler bir sonraki çağrıda fail-closed engellenecektir.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            reg.delete_catalog_entry(
                entry.catalog_entry_id,
                expected_revision=self._snapshot.revision if self._snapshot else None,
            )
            self._selected_catalog_entry_id = None
            self._emit_after_commit('ok', f'Model katalogdan silindi: {entry.raw_model_id}.')
        except Exception as exc:
            self._set_status('error', f'Model silinemedi: {_sanitize_ui_error(exc)}')

    def start_discovery_for_selected(self) -> bool:
        """Explicit operator-triggered async `GET /models` discovery with cancellation & stale-result protection."""
        if self._locked or self._closed or _worker_active(self._discovery_worker):
            return False
        inst = self._current_instance()
        acct = self._current_account()
        if inst is None or acct is None:
            self._set_status('error', 'Model keşfi için önce bir sağlayıcı ve bağlı hesap seçin.')
            return False
        if acct.binding_state != 'bound':
            self._set_status('error', 'Hesap uç nokta yeniden bağlaması (rebind_required) bekliyor; önce anahtarı döndürün/bağlayın.')
            return False
        self._discovery_seq += 1
        gen = self._discovery_seq
        reg = self.get_registry(with_write_deps=True)
        worker = ApiDiscoveryWorker(
            generation=gen,
            registry=reg,
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            transport=self._transport,
            expected_revision=self._snapshot.revision if self._snapshot else None,
        )
        self._discovery_worker = worker
        _api_workers.add(worker)
        worker.finished.connect(lambda w=worker: self._on_discovery_worker_finished(w))
        worker.completed.connect(self._on_discovery_completed)
        self._set_status('info', f'Modeller keşfediliyor ({inst.display_name} · {acct.display_label} · GET {inst.endpoint_paths.models_path})…')
        worker.start()
        self._update_button_states()
        return True

    def _on_discover_models(self) -> None:
        self.start_discovery_for_selected()

    def cancel_active_discovery(self, *, silent: bool = False) -> bool:
        """Cancel in-flight discovery and bump generation token so late results are always ignored."""
        was_running = _worker_active(self._discovery_worker)
        self._discovery_seq += 1
        if was_running and self._discovery_worker is not None:
            self._discovery_worker.request_cancel()
            if not silent:
                self._set_status('locked', 'Model keşfi iptal edildi; geç gelen sonuçlar yoksayılacak.')
        self._update_button_states()
        return was_running

    def _on_discovery_worker_finished(self, worker: ApiDiscoveryWorker) -> None:
        _api_workers.discard(worker)
        if self._discovery_worker is worker:
            self._discovery_worker = None
        if not self._closed:
            self._update_button_states()

    def _on_discovery_completed(self, generation: int, payload: dict[str, Any]) -> None:
        if self._closed or generation != self._discovery_seq:
            return
        if payload.get('cancelled'):
            self._set_status('locked', 'Model keşfi iptal edildi (katalog değiştirilmedi).')
            self._update_button_states()
            return
        if payload.get('ok'):
            part_note = '' if payload.get('catalog_complete', True) else ' (UYARI: kısmi/tamamlanmamış katalog)'
            self._emit_after_commit(
                'ok',
                f"Model keşfi tamamlandı: {payload.get('observed_count', 0)} model gözlemlendi "
                f"({payload.get('elapsed_seconds', 0)}s){part_note}.",
            )
        else:
            err = payload.get('error') or payload.get('error_code') or payload.get('status') or 'bilinmeyen hata'
            self.refresh_from_registry()
            self._set_status('error', f'Model keşfi başarısız (önceki katalog korundu): {err}')
            self.registryChanged.emit()

    def _on_test_model(self) -> None:
        if self._locked or self._closed or _worker_active(self._test_worker):
            return
        inst = self._current_instance()
        acct = self._current_account()
        entry = self._current_model_entry()
        if inst is None or acct is None or entry is None or self._snapshot is None:
            return
        test_adm = evaluate_connection_test_admission(entry, inst, acct, safety_reserve_tokens=512)
        if not test_adm.admissible:
            self._set_status(
                'error',
                'Model test edilemedi — bağlantı testi kabul engelleri: ' + ', '.join(test_adm.blocking_reasons),
            )
            return
        transfer = (
            self._transfer_grants_provider()
            if self._transfer_grants_provider is not None
            else {'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False}
        )
        if not transfer.get('allow_goal') or not transfer.get('allow_task_scope'):
            self._set_status(
                'error',
                'Bulut veri aktarım izinleri (amaç + kapsam) kapalı: "Yerel ve Bulut Sağlayıcılar" sekmesinden izin açmadan canlı test gönderilmez.',
            )
            return
        reg = self.get_registry(with_write_deps=True)
        allow_disabled_test_only = not entry.enabled_for_roles
        try:
            if allow_disabled_test_only:
                profile = build_api_provider_connection_test_profile(
                    self._snapshot,
                    registry_dir=reg.directory,
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id=entry.raw_model_id,
                    enrich=True,
                )
            else:
                profile = build_api_provider_profile(
                    self._snapshot,
                    registry_dir=reg.directory,
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id=entry.raw_model_id,
                    enrich=True,
                )
        except Exception as exc:
            self._set_status('error', f'Test profili oluşturulamadı: {_sanitize_ui_error(exc)}')
            return
        wire_cap = resolve_connection_test_output_cap(int(profile['output_tokens']))
        probe_effort = resolve_connection_test_reasoning_effort(
            entry.capabilities.reasoning_mode,
            entry.capabilities.reasoning_allowed_efforts,
        )
        effort_line = f' · effort={probe_effort}' if probe_effort is not None else ''
        role_note = 'Rol seçimi kapalı kalır (enabled_for_roles=False).\n' if allow_disabled_test_only else ''
        confirm_body = (
            f'{inst.display_name} · {acct.display_label} ({acct.secret_ref.masked_hint})\n'
            f'{inst.base_url}\n{entry.raw_model_id}\n\n'
            f'Tek sentetik hazır-durum isteği (max_calls=1)\n'
            f'İstenen en çok {wire_cap} token çıktı{effort_line}.\n'
            f'{connection_test_unit_price(entry.pricing.to_dict())}.\n'
            'Ücret doğabilir. Kullanım ve fatura belirsizdir. Sunucunun tavana uyması garanti edilmez.\n'
            f'{role_note}\nBağlantı testi gönderilsin mi?'
        )
        target_id = (inst.instance_id, acct.account_id, entry.raw_model_id)
        confirmed_generation = self._test_seq
        confirmed = confirm_api_connection_test(self, confirm_body)
        if self._test_seq != confirmed_generation:
            return
        if not confirmed:
            self._set_status('info', 'Bağlantı testi iptal edildi (0 istek gönderildi).')
            return
        if self._locked or self._closed or _worker_active(self._test_worker):
            return
        if (self._current_instance(), self._current_account(), self._current_model_entry()) != (inst, acct, entry):
            return
        if self._transfer_grants_provider is not None:
            transfer = self._transfer_grants_provider()
            if not transfer.get('allow_goal') or not transfer.get('allow_task_scope'):
                self._set_status('error', 'Bulut veri aktarım izinleri değişti. Bağlantı testi gönderilmedi.')
                return
        self._test_seq += 1
        gen = self._test_seq
        worker = ApiModelConnectionTestWorker(
            generation=gen,
            profile=profile,
            registry=reg,
            transfer=transfer,
            transport=self._transport,
            allow_disabled_for_roles_test_only=allow_disabled_test_only,
            target_identity=target_id,
            enabled_for_roles_before=entry.enabled_for_roles,
        )
        self._test_worker = worker
        _api_workers.add(worker)
        worker.finished.connect(lambda w=worker: self._on_test_worker_finished(w))
        worker.completed.connect(self._on_test_completed)
        self._set_status('info', f'Bağlantı testi gönderiliyor ({entry.raw_model_id})…')
        worker.start()
        self._update_button_states()

    def _on_test_worker_finished(self, worker: ApiModelConnectionTestWorker) -> None:
        _api_workers.discard(worker)
        if self._test_worker is worker:
            self._test_worker = None
        if not self._closed:
            self._update_button_states()

    def _on_test_completed(self, generation: int, result: dict[str, Any]) -> None:
        if self._closed or generation != self._test_seq:
            return
        target_id = result.get('target_identity')
        inst = self._current_instance()
        acct = self._current_account()
        entry = self._current_model_entry()
        current_id = (
            (inst.instance_id, acct.account_id, entry.raw_model_id)
            if (inst is not None and acct is not None and entry is not None)
            else None
        )
        if target_id is not None and current_id != target_id:
            # Selection changed while test was in flight; discard stale result cleanly.
            return
        if result.get('cancelled'):
            self._set_status('locked', 'Bağlantı testi iptal edildi.')
            return
        self._last_test_result = dict(result)
        if result.get('ok'):
            role_suffix = (
                ' · rol seçimi kapalı kaldı (otomatik açılmadı)'
                if not result.get('enabled_for_roles_before', True)
                else ''
            )
            cap_suffix = (
                f" · maks. {result.get('wire_max_tokens')} token"
                if result.get('wire_max_tokens') is not None
                else ''
            )
            self._set_status(
                'ok',
                f"Bağlantı testi DOĞRULANDI: {result.get('model')} ({result.get('elapsed')}s{cap_suffix} · "
                f"model ağırlığı bağımsız doğrulanmaz{role_suffix}).",
            )
        else:
            self._set_status(
                'error',
                f"Bağlantı testi BAŞARISIZ ({result.get('model')}): {result.get('reason') or result.get('state')}",
            )

    def _on_reconcile_journal(self) -> None:
        if self._locked:
            return
        ans = QMessageBox.question(
            self,
            'Uzlaştırma Günlüğünü Çalıştır',
            'Bekleyen SecretStore / registry.json uzlaştırma işlemlerini yeniden denemek istiyor musunuz?\n'
            '(Belirsiz kayıtlar elle inceleme için korunur; aktif görevlerin kullandığı sırlar silinmez.)',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        try:
            reg = self.get_registry(with_write_deps=True)
            out = reg.reconcile_journal(purge_uncommitted_orphans=True, retry_pending_deletes=True)
            self._emit_after_commit(
                'ok' if out.remaining_entries == 0 else 'locked',
                f'Uzlaştırma tamamlandı: çözülen={out.resolved_entries}, kalan={out.remaining_entries}, belirsiz={out.uncertain_entries}.',
            )
        except Exception as exc:
            self._set_status('error', f'Uzlaştırma başarısız: {_sanitize_ui_error(exc)}')
