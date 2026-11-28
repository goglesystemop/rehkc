"""Multi-window responsive workspace layout for AnkaRe Goal-Oriented Static Analysis.

Provides:
- Versioned, screen-clamped window geometry persistence (`workspace_layout_v1.json`)
  under `rehkc_paths.config_dir()` (respecting REHKC_CONFIG_DIR / XDG_CONFIG_HOME).
- Consistent native-compatible Qt theme stylesheet aligned with `rea_gui.LIGHT_THEME_QSS`.
- Three independent, resizable, maximizable top-level settings windows sharing a
  single source of truth with `GoalDialog` and `RolePanel` (zero duplicate widgets):
    1. `AnalysisSettingsWindow`  — Target, Goal, Engine, LAB/IDA/x64dbg, TaskContract, Tools, Privileges, Readiness
    2. `RoleAssignmentsWindow`   — Decision Roles (Planner/Analyst/Analyst-Review/Critic), Fallback, Assistant Engineer
    3. `ProviderAccountsWindow`  — Antigravity Accounts & Official CLI Session, Local/Cloud Providers, Health
- Clean programmatic extension hooks for future Dynamic API Providers (Phase 1D
  INTERFACE-CONTRACT-1D-1E) and saved model profiles — with zero fake UI controls.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

from PyQt5.QtCore import QEvent, QRect, Qt, QTimer
from PyQt5.QtGui import QFontMetrics
from PyQt5.QtWidgets import (
    QApplication,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLayout,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from rehkc_paths import config_dir


LAYOUT_SCHEMA = 'ankare.workspace-layout/1'
LAYOUT_FILENAME = 'workspace_layout_v1.json'

DEFAULT_WINDOW_SPECS = {
    'goal_workspace': {'width': 1320, 'height': 860, 'min_w': 880, 'min_h': 560},
    'analysis_settings': {'width': 980, 'height': 720, 'min_w': 720, 'min_h': 500},
    'role_assignments': {'width': 1240, 'height': 740, 'min_w': 760, 'min_h': 520},
    'provider_accounts': {'width': 980, 'height': 720, 'min_w': 720, 'min_h': 500},
}


WORKSPACE_QSS = """
QDialog, QWidget {
    background-color: #F8FAFC;
    color: #0F172A;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Ubuntu", "Noto Sans", "DejaVu Sans", sans-serif;
    font-size: 13px;
    selection-background-color: #2563EB;
    selection-color: #FFFFFF;
}

QMenuBar {
    background-color: #FFFFFF;
    color: #0F172A;
    border-bottom: 1px solid #E2E8F0;
    padding: 2px 6px;
}

QMenuBar::item {
    padding: 5px 10px;
    border-radius: 4px;
    background: transparent;
}

QMenuBar::item:selected {
    background-color: #EFF6FF;
    color: #1D4ED8;
}

QMenu {
    background-color: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 4px;
}

QMenu::item {
    padding: 6px 20px 6px 12px;
    border-radius: 4px;
}

QMenu::item:selected {
    background-color: #EFF6FF;
    color: #1D4ED8;
}

QMenu::separator {
    height: 1px;
    background-color: #E2E8F0;
    margin: 4px 0;
}

QFrame[card="true"] {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
}

QFrame[banner="info"] {
    background-color: #EFF6FF;
    border: 1px solid #BFDBFE;
    border-radius: 6px;
}

QFrame[banner="locked"] {
    background-color: #FEF3C7;
    border: 1px solid #F59E0B;
    border-radius: 6px;
}

QFrame[banner="error"] {
    background-color: #FEF2F2;
    border: 1px solid #FCA5A5;
    border-radius: 6px;
}

QFrame[banner="ok"] {
    background-color: #ECFDF5;
    border: 1px solid #A7F3D0;
    border-radius: 6px;
}

QFrame[card="true"] QLabel,
QFrame[banner="info"] QLabel,
QFrame[banner="locked"] QLabel,
QFrame[banner="error"] QLabel,
QFrame[banner="ok"] QLabel {
    background: transparent;
}

QLabel[role="title"] {
    font-size: 15px;
    font-weight: 700;
    color: #0F172A;
}

QLabel[role="subtitle"] {
    font-size: 12px;
    color: #475569;
}

QLabel[role="key"] {
    font-size: 12px;
    font-weight: 700;
    color: #334155;
}

QLabel[role="value"] {
    font-size: 12px;
    color: #0F172A;
}

QLabel[pill="ok"] {
    background-color: #DCFCE7;
    color: #166534;
    border: 1px solid #86EFAC;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12px;
    font-weight: 700;
}

QLabel[pill="warn"] {
    background-color: #FEF3C7;
    color: #92400E;
    border: 1px solid #FCD34D;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12px;
    font-weight: 700;
}

QLabel[pill="error"] {
    background-color: #FEE2E2;
    color: #991B1B;
    border: 1px solid #FCA5A5;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12px;
    font-weight: 700;
}

QLabel[pill="neutral"] {
    background-color: #F1F5F9;
    color: #334155;
    border: 1px solid #CBD5E1;
    border-radius: 10px;
    padding: 2px 10px;
    font-size: 12px;
    font-weight: 600;
}

QPushButton[pill="ok"] {
    background-color: #DCFCE7;
    color: #166534;
    border: 1px solid #86EFAC;
    border-radius: 10px;
    padding: 1px 10px;
    min-height: 0px;
    max-height: 22px;
    font-size: 12px;
    font-weight: 700;
}
QPushButton[pill="ok"]:hover {
    background-color: #BBF7D0;
    border-color: #4ADE80;
    color: #14532D;
}

QPushButton[pill="warn"] {
    background-color: #FEF3C7;
    color: #92400E;
    border: 1px solid #F59E0B;
    border-radius: 10px;
    padding: 1px 10px;
    min-height: 0px;
    max-height: 22px;
    font-size: 12px;
    font-weight: 700;
}
QPushButton[pill="warn"]:hover {
    background-color: #FDE68A;
    border-color: #D97706;
    color: #78350F;
}

QPushButton[pill="error"] {
    background-color: #FEE2E2;
    color: #991B1B;
    border: 1px solid #EF4444;
    border-radius: 10px;
    padding: 1px 10px;
    min-height: 0px;
    max-height: 22px;
    font-size: 12px;
    font-weight: 700;
}
QPushButton[pill="error"]:hover {
    background-color: #FECACA;
    border-color: #DC2626;
    color: #7F1D1D;
}

QPushButton[pill="neutral"] {
    background-color: #F1F5F9;
    color: #334155;
    border: 1px solid #CBD5E1;
    border-radius: 10px;
    padding: 1px 10px;
    min-height: 0px;
    max-height: 22px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton[pill="neutral"]:hover {
    background-color: #E2E8F0;
    border-color: #94A3B8;
    color: #0F172A;
}

QPushButton[pill="ok"]:focus,
QPushButton[pill="warn"]:focus,
QPushButton[pill="error"]:focus,
QPushButton[pill="neutral"]:focus {
    border: 2px solid #2563EB;
}

QGroupBox {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    margin-top: 12px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
    color: #1E293B;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    top: 2px;
    padding: 0 6px;
    background-color: #FFFFFF;
    color: #1E293B;
}

QGroupBox QLabel {
    background: transparent;
}

QGroupBox QCheckBox {
    background-color: #FFFFFF;
    spacing: 6px;
}

QCheckBox {
    spacing: 6px;
    color: #0F172A;
}

QTableWidget QLineEdit {
    padding: 2px 5px;
    min-height: 18px;
}

QTableWidget QComboBox {
    padding: 1px 4px;
    min-height: 18px;
}

QTableWidget QComboBox::drop-down {
    width: 16px;
}

QTableWidget QSpinBox {
    min-height: 22px;
}

QPushButton {
    background-color: #FFFFFF;
    color: #1E293B;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 6px 12px;
    min-height: 22px;
    font-weight: 500;
}

QPushButton:hover {
    background-color: #F1F5F9;
    border-color: #94A3B8;
    color: #0F172A;
}

QPushButton:pressed {
    background-color: #E2E8F0;
}

QPushButton:disabled {
    background-color: #F1F5F9;
    color: #94A3B8;
    border-color: #E2E8F0;
}

QPushButton[variant="primary"] {
    background-color: #2563EB;
    color: #FFFFFF;
    border: 1px solid #1D4ED8;
    font-weight: 600;
}

QPushButton[variant="primary"]:hover {
    background-color: #1D4ED8;
    border-color: #1E40AF;
    color: #FFFFFF;
}

QPushButton[variant="primary"]:disabled {
    background-color: #93C5FD;
    border-color: #93C5FD;
    color: #EFF6FF;
}

QPushButton[variant="nav"] {
    background-color: #EFF6FF;
    color: #1D4ED8;
    border: 1px solid #BFDBFE;
    font-weight: 600;
    padding: 7px 14px;
}

QPushButton[variant="nav"]:hover {
    background-color: #DBEAFE;
    border-color: #93C5FD;
    color: #1E3A8A;
}

QPushButton[variant="danger"] {
    background-color: #FFFFFF;
    color: #B91C1C;
    border: 1px solid #FCA5A5;
    font-weight: 600;
}

QPushButton[variant="danger"]:hover {
    background-color: #FEF2F2;
    border-color: #EF4444;
    color: #991B1B;
}

QPushButton[variant="danger"]:disabled {
    background-color: #F1F5F9;
    color: #94A3B8;
    border-color: #E2E8F0;
}

QLineEdit, QPlainTextEdit, QComboBox {
    background-color: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 5px 8px;
    min-height: 20px;
}

QSpinBox {
    min-height: 26px;
}

QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {
    border: 1px solid #2563EB;
}

QLineEdit:read-only {
    background-color: #F8FAFC;
    color: #334155;
}

QComboBox:disabled, QSpinBox:disabled, QLineEdit:disabled {
    background-color: #F1F5F9;
    color: #64748B;
}

QTableWidget {
    background-color: #FFFFFF;
    alternate-background-color: #F8FAFC;
    gridline-color: #E2E8F0;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    color: #0F172A;
}

QHeaderView::section {
    background-color: #F1F5F9;
    color: #1E293B;
    border: none;
    border-right: 1px solid #E2E8F0;
    border-bottom: 1px solid #CBD5E1;
    padding: 6px 8px;
    font-weight: 600;
}

QTabWidget::pane {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    top: -1px;
}

QTabBar::tab {
    background-color: #F1F5F9;
    color: #475569;
    border: 1px solid #CBD5E1;
    border-bottom: none;
    padding: 7px 14px;
    margin-right: 3px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: normal;
}

QTabBar::tab:selected {
    background-color: #FFFFFF;
    color: #1D4ED8;
    border-bottom: 2px solid #2563EB;
}

QTabBar::tab:hover:!selected {
    background-color: #E2E8F0;
    color: #0F172A;
}

QProgressBar {
    background-color: #E2E8F0;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    text-align: center;
    color: #0F172A;
    font-weight: 600;
    min-height: 20px;
}

QProgressBar::chunk {
    background-color: #2563EB;
    border-radius: 5px;
}

QScrollArea {
    border: none;
    background: transparent;
}

QScrollBar:vertical {
    border: none;
    background: #F1F5F9;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #CBD5E1;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::handle:vertical:hover {
    background: #94A3B8;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    height: 0px;
    width: 0px;
}

QScrollBar:horizontal {
    border: none;
    background: #F1F5F9;
    height: 10px;
    border-radius: 5px;
}

QScrollBar::handle:horizontal {
    background: #CBD5E1;
    border-radius: 5px;
    min-width: 24px;
}

QSplitter::handle {
    background-color: #E2E8F0;
}

QSplitter::handle:vertical {
    height: 5px;
}
"""


def _available_screen_geometry(widget=None) -> QRect:
    """Return usable screen area for clamping; safe in offscreen and multi-monitor setups."""
    screen = None
    if widget is not None:
        try:
            wh = widget.windowHandle()
            if wh is not None and wh.screen() is not None:
                screen = wh.screen()
        except Exception:
            screen = None
    app = QApplication.instance()
    if screen is None and app is not None:
        try:
            if widget is not None:
                screen = app.screenAt(widget.frameGeometry().center())
        except Exception:
            screen = None
        if screen is None:
            try:
                screen = app.primaryScreen()
            except Exception:
                screen = None
    if screen is not None:
        rect = screen.availableGeometry()
        if rect.width() >= 320 and rect.height() >= 240:
            return rect
    return QRect(0, 0, 1280, 720)


def clamp_rect_to_available(rect: QRect, available: QRect, *, min_w: int, min_h: int) -> QRect:
    """Clamp a desired window rectangle cleanly inside the given screen available geometry."""
    avail_w = max(320, int(available.width()))
    avail_h = max(240, int(available.height()))
    margin_x = 16 if avail_w >= 800 else 4
    margin_y = 24 if avail_h >= 600 else 4
    max_w = max(320, avail_w - margin_x)
    max_h = max(240, avail_h - margin_y)
    eff_min_w = min(min_w, max_w)
    eff_min_h = min(min_h, max_h)
    w = max(eff_min_w, min(int(rect.width()), max_w))
    h = max(eff_min_h, min(int(rect.height()), max_h))
    x = int(rect.x())
    y = int(rect.y())
    min_x = int(available.left())
    max_x = int(available.left()) + max(0, avail_w - w)
    min_y = int(available.top())
    max_y = int(available.top()) + max(0, avail_h - h)
    x = max(min_x, min(x, max_x))
    y = max(min_y, min(y, max_y))
    return QRect(x, y, w, h)


class WorkspaceGeometryStore:
    """Isolated versioned JSON geometry store under `rehkc_paths.config_dir()`."""

    def __init__(self, path: Path | None = None):
        self._explicit_path = Path(path) if path is not None else None

    @property
    def path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path
        return config_dir() / LAYOUT_FILENAME

    def load_all(self) -> dict:
        p = self.path
        if not p.is_file():
            return {'schema': LAYOUT_SCHEMA, 'windows': {}}
        try:
            raw = json.loads(p.read_text(encoding='utf-8'))
            if isinstance(raw, dict) and raw.get('schema') == LAYOUT_SCHEMA and isinstance(raw.get('windows'), dict):
                return raw
        except (OSError, ValueError, TypeError):
            pass
        return {'schema': LAYOUT_SCHEMA, 'windows': {}}

    def save_all(self, data: dict) -> bool:
        p = self.path
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix('.tmp')
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            os.replace(tmp, p)
            return True
        except OSError:
            return False

    def load_window(self, key: str) -> dict | None:
        entry = self.load_all().get('windows', {}).get(key)
        if not isinstance(entry, dict):
            return None
        required = ('x', 'y', 'width', 'height')
        if not all(isinstance(entry.get(k), int) for k in required):
            return None
        return {
            'x': entry['x'],
            'y': entry['y'],
            'width': entry['width'],
            'height': entry['height'],
            'maximized': bool(entry.get('maximized', False)),
        }

    def save_window(self, key: str, widget: QWidget) -> bool:
        if widget is None:
            return False
        try:
            is_max = bool(widget.isMaximized())
            geom = widget.normalGeometry() if is_max and widget.normalGeometry().isValid() else widget.geometry()
            if not geom.isValid() or geom.width() < 200 or geom.height() < 150:
                return False
            data = self.load_all()
            data.setdefault('windows', {})[key] = {
                'x': int(geom.x()),
                'y': int(geom.y()),
                'width': int(geom.width()),
                'height': int(geom.height()),
                'maximized': is_max,
            }
            return self.save_all(data)
        except RuntimeError:
            return False

    def reset_window(self, key: str) -> bool:
        data = self.load_all()
        if key in data.get('windows', {}):
            data['windows'].pop(key, None)
            return self.save_all(data)
        return True

    def reset_all(self) -> bool:
        return self.save_all({'schema': LAYOUT_SCHEMA, 'windows': {}})

    def apply_to_widget(self, key: str, widget: QWidget, *, force_default: bool = False, available: QRect | None = None) -> QRect:
        spec = DEFAULT_WINDOW_SPECS.get(key, {'width': 980, 'height': 700, 'min_w': 700, 'min_h': 480})
        avail = available if available is not None else _available_screen_geometry(widget)
        eff_min_w = min(spec['min_w'], max(320, avail.width() - 24))
        eff_min_h = min(spec['min_h'], max(240, avail.height() - 36))
        widget.setMinimumSize(eff_min_w, eff_min_h)
        saved = None if force_default else self.load_window(key)
        if saved is not None:
            desired = QRect(saved['x'], saved['y'], saved['width'], saved['height'])
            clamped = clamp_rect_to_available(desired, avail, min_w=spec['min_w'], min_h=spec['min_h'])
            widget.setGeometry(clamped)
            if saved.get('maximized'):
                widget.setWindowState(widget.windowState() | Qt.WindowMaximized)
            else:
                widget.setWindowState(widget.windowState() & ~Qt.WindowMaximized)
            return clamped
        def_w = spec['width']
        def_h = spec['height']
        cx = avail.left() + max(0, (avail.width() - min(def_w, avail.width() - 16)) // 2)
        cy = avail.top() + max(0, (avail.height() - min(def_h, avail.height() - 24)) // 2)
        clamped = clamp_rect_to_available(QRect(cx, cy, def_w, def_h), avail, min_w=spec['min_w'], min_h=spec['min_h'])
        widget.setWindowState(widget.windowState() & ~Qt.WindowMaximized)
        widget.setGeometry(clamped)
        return clamped


class _VerticalScrollArea(QScrollArea):
    """Vertical-only QScrollArea that recomputes height-for-width cleanly on show, resize, and dynamic section toggles."""

    def __init__(self, content_widget: QWidget, parent=None):
        super().__init__(parent)
        self._refreshing = False
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.setFrameShape(QFrame.NoFrame)
        content_widget.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.setWidget(content_widget)
        content_widget.installEventFilter(self)

    @staticmethod
    def _invalidate_tree(widget: QWidget) -> None:
        for child in widget.findChildren(QWidget):
            lay = child.layout()
            if lay is not None:
                lay.invalidate()
            child.updateGeometry()
        lay = widget.layout()
        if lay is not None:
            lay.invalidate()
        widget.updateGeometry()

    def refresh_content_layout(self) -> None:
        if self._refreshing:
            return
        content = self.widget()
        if content is None:
            return
        self._refreshing = True
        try:
            self._invalidate_tree(content)
            content.setMinimumHeight(0)
            lay = content.layout()
            vw = self.viewport().width()
            if vw < 120:
                vw = max(240, self.width() - 16)
            if lay is not None:
                lay.activate()
                if lay.hasHeightForWidth():
                    needed_h = lay.totalHeightForWidth(vw)
                else:
                    needed_h = max(lay.totalSizeHint().height(), lay.totalMinimumSize().height())
                needed_h = max(needed_h, lay.totalMinimumSize().height(), content.sizeHint().height())
            else:
                needed_h = content.sizeHint().height()
            vp_h = max(0, self.viewport().height())
            target_h = max(vp_h, int(needed_h))
            content.setMinimumHeight(int(needed_h))
            if content.width() != vw or content.height() != target_h:
                content.resize(vw, target_h)
            if lay is not None:
                lay.activate()
            for child in content.findChildren(QWidget):
                clay = child.layout()
                if clay is not None and not child.isHidden():
                    clay.activate()
            self.updateGeometry()
            self.viewport().updateGeometry()
        finally:
            self._refreshing = False

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if obj is self.widget() and event.type() in (QEvent.LayoutRequest, QEvent.Show):
            self.refresh_content_layout()
        return super().eventFilter(obj, event)

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh_content_layout()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.refresh_content_layout()


def make_vertical_scroll_page(content_widget: QWidget) -> QScrollArea:
    """Wrap a settings page in a vertical-only QScrollArea (no horizontal scrolling)."""
    return _VerticalScrollArea(content_widget)


class ElidedLabel(QLabel):
    """Single-line label that elides long text cleanly and preserves full text in tooltip."""

    def __init__(self, text: str = '', *, mode=Qt.ElideMiddle, parent=None):
        super().__init__(parent)
        self._full_text = str(text)
        self._elide_mode = mode
        self.setTextFormat(Qt.PlainText)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.setMinimumWidth(60)
        self._apply_elide()

    def fullText(self) -> str:
        return self._full_text

    def setText(self, text: str) -> None:  # noqa: N802 - Qt API naming
        self._full_text = str(text or '')
        self.setToolTip(self._full_text)
        self._apply_elide()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._apply_elide()

    def _apply_elide(self) -> None:
        avail = max(40, self.width() - 4)
        fm = QFontMetrics(self.font())
        elided = fm.elidedText(self._full_text, self._elide_mode, avail)
        super().setText(elided)


class ManagedWorkspaceWindow(QDialog):
    """Base top-level resizable/maximizable settings window with SSOT snapshot/apply/cancel semantics."""

    def __init__(self, goal_dialog, *, window_key: str, title: str, geometry_store: WorkspaceGeometryStore):
        super().__init__(
            goal_dialog,
            Qt.Window | Qt.WindowMinimizeButtonHint | Qt.WindowMaximizeButtonHint | Qt.WindowCloseButtonHint,
        )
        self.goal_dialog = goal_dialog
        self.window_key = window_key
        self.geometry_store = geometry_store
        self._allow_real_close = False
        self._geometry_initialized = False
        self._snapshot = None
        self._locked = False
        self.setWindowTitle(title)
        self.setObjectName(window_key)
        self.setAccessibleName(title)
        self.setStyleSheet(WORKSPACE_QSS)

        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(14, 12, 14, 12)
        self._root_layout.setSpacing(10)

        # Top lock banner (hidden unless run active / record opened)
        self.lock_banner = QFrame()
        self.lock_banner.setProperty('banner', 'locked')
        lock_lay = QHBoxLayout(self.lock_banner)
        lock_lay.setContentsMargins(10, 6, 10, 6)
        self.lock_banner_label = QLabel(
            'Aktif görev veya açılmış kayıt kilitli: ayarlar salt-okunur görüntüleniyor; değişiklik için "Yeni analiz" başlatın.'
        )
        self.lock_banner_label.setWordWrap(True)
        self.lock_banner_label.setTextFormat(Qt.PlainText)
        lock_lay.addWidget(self.lock_banner_label)
        self.lock_banner.setVisible(False)
        self._root_layout.addWidget(self.lock_banner)

        # Header area populated by subclasses
        self.header_widget = QWidget()
        self.header_layout = QHBoxLayout(self.header_widget)
        self.header_layout.setContentsMargins(0, 0, 0, 0)
        self.header_layout.setSpacing(10)
        self._root_layout.addWidget(self.header_widget)

        # Main tab widget
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(False)
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._root_layout.addWidget(self.tabs, 1)

        # Inline validation / status banner
        self.validation_frame = QFrame()
        self.validation_frame.setProperty('banner', 'info')
        val_lay = QHBoxLayout(self.validation_frame)
        val_lay.setContentsMargins(10, 6, 10, 6)
        self.validation_label = QLabel('')
        self.validation_label.setWordWrap(True)
        self.validation_label.setTextFormat(Qt.PlainText)
        val_lay.addWidget(self.validation_label)
        self.validation_frame.setVisible(False)
        self._root_layout.addWidget(self.validation_frame)

        # Bottom action bar
        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.reset_size_button = QPushButton('Varsayılan Boyut')
        self.reset_size_button.setToolTip('Bu pencereyi mevcut ekrana uygun varsayılan boyuta ve konuma döndürür.')
        self.reset_size_button.clicked.connect(self.reset_geometry)
        footer.addWidget(self.reset_size_button)
        footer.addStretch(1)

        self.apply_button = QPushButton('Uygula')
        self.apply_button.setAccessibleName('Ayarları doğrula ve uygula')
        self.apply_button.clicked.connect(self.apply_changes)
        self.ok_button = QPushButton('Tamam')
        self.ok_button.setProperty('variant', 'primary')
        self.ok_button.setAccessibleName('Ayarları doğrula, uygula ve pencereyi kapat')
        self.ok_button.clicked.connect(self.accept_and_hide)
        self.cancel_button = QPushButton('İptal')
        self.cancel_button.setAccessibleName('Bu penceredeki kaydedilmemiş değişiklikleri geri al ve kapat')
        self.cancel_button.clicked.connect(self.cancel_and_revert)
        for btn in (self.apply_button, self.ok_button, self.cancel_button):
            footer.addWidget(btn)
        self._root_layout.addLayout(footer)

    def _set_banner(self, kind: str, text: str) -> None:
        if not text:
            self.validation_frame.setVisible(False)
            self.validation_label.clear()
            return
        self.validation_frame.setProperty('banner', kind)
        self.validation_frame.style().unpolish(self.validation_frame)
        self.validation_frame.style().polish(self.validation_frame)
        self.validation_label.setText(text)
        self.validation_frame.setVisible(True)

    def set_locked_state(self, locked: bool, reason: str = '') -> None:
        self._locked = bool(locked)
        self.lock_banner.setVisible(self._locked)
        if reason:
            self.lock_banner_label.setText(reason)
        self.apply_button.setEnabled(not self._locked)
        self.ok_button.setVisible(not self._locked)
        self.cancel_button.setText('Kapat' if self._locked else 'İptal')

    def _on_tab_changed(self, _index: int = -1) -> None:
        self.refresh_scroll_pages()

    def refresh_scroll_pages(self) -> None:
        for idx in range(self.tabs.count()):
            page = self.tabs.widget(idx)
            if isinstance(page, _VerticalScrollArea):
                page.refresh_content_layout()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh_scroll_pages()

    def show_and_focus(self, *, tab_index: int | None = None) -> None:
        was_visible = self.isVisible()
        if not self._geometry_initialized:
            self.geometry_store.apply_to_widget(self.window_key, self)
            self._geometry_initialized = True
        if not was_visible:
            self._set_banner('info', '')
            if not self._locked:
                self._snapshot = self.capture_snapshot()
        if tab_index is not None and 0 <= tab_index < self.tabs.count():
            self.tabs.setCurrentIndex(tab_index)
        self.refresh_view()
        self.show()
        self.refresh_scroll_pages()
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def reset_geometry(self) -> QRect:
        self.geometry_store.reset_window(self.window_key)
        rect = self.geometry_store.apply_to_widget(self.window_key, self, force_default=True)
        self._geometry_initialized = True
        return rect

    def save_geometry(self) -> bool:
        if self._geometry_initialized:
            return self.geometry_store.save_window(self.window_key, self)
        return False

    def capture_snapshot(self) -> dict:
        return {}

    def restore_snapshot(self, snapshot: dict) -> None:
        pass

    def validate_window(self) -> tuple[bool, str, QWidget | None, int | None]:
        return True, '', None, None

    def refresh_view(self) -> None:
        pass

    def apply_changes(self) -> bool:
        if self._locked:
            self._set_banner('locked', 'Aktif görev veya açılmış kayıt kilitli olduğundan ayarlar değiştirilemez.')
            return False
        ok, message, focus_widget, tab_idx = self.validate_window()
        if not ok:
            if tab_idx is not None and 0 <= tab_idx < self.tabs.count():
                self.tabs.setCurrentIndex(tab_idx)
            self._set_banner('error', message)
            if focus_widget is not None:
                try:
                    focus_widget.setFocus()
                except RuntimeError:
                    pass
            return False
        self._snapshot = self.capture_snapshot()
        self.goal_dialog._sync_workspace_views()
        self._set_banner('ok', message or 'Ayarlar doğrulandı ve çalışma alanına uygulandı.')
        return True

    def accept_and_hide(self) -> bool:
        if self._locked:
            self.save_geometry()
            self.hide()
            return True
        if not self.apply_changes():
            return False
        self.save_geometry()
        self.hide()
        return True

    def cancel_and_revert(self) -> None:
        if not self._locked and self._snapshot is not None:
            self.restore_snapshot(self._snapshot)
            self.goal_dialog._sync_workspace_views()
        self._set_banner('info', '')
        self.save_geometry()
        self.hide()

    def reject(self) -> None:
        # Pressing Escape triggers reject() on QDialog — map cleanly to cancel_and_revert()
        self.cancel_and_revert()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._allow_real_close:
            self.save_geometry()
            event.accept()
            return
        event.ignore()
        self.cancel_and_revert()

    def force_close_for_shutdown(self) -> None:
        self.save_geometry()
        self._allow_real_close = True
        self.close()


class AnalysisSettingsWindow(ManagedWorkspaceWindow):
    """Top-level window (a): Target, Goal, Engine, LAB/IDA/x64dbg, TaskContract, Tools, Privileges, Readiness."""

    def __init__(self, goal_dialog, *, geometry_store: WorkspaceGeometryStore):
        super().__init__(
            goal_dialog,
            window_key='analysis_settings',
            title='AnkaRe — Analiz Ayarları (Hedef · Ortam · Sözleşme · Yetkiler)',
            geometry_store=geometry_store,
        )
        hdr_title = QLabel('Analiz Ayarları')
        hdr_title.setProperty('role', 'title')
        hdr_sub = QLabel('Hedef PE/ELF, analiz amacı, yerel/uzak LAB yürütme ortamı, görev şartları, araç bütçesi ve yetki sınırları.')
        hdr_sub.setProperty('role', 'subtitle')
        hdr_sub.setWordWrap(True)
        hdr_box = QVBoxLayout()
        hdr_box.setSpacing(2)
        hdr_box.addWidget(hdr_title)
        hdr_box.addWidget(hdr_sub)
        self.header_layout.addLayout(hdr_box, 1)

        self.btn_goto_roles = QPushButton('Rol ve Model Atamaları…')
        self.btn_goto_roles.setProperty('variant', 'nav')
        self.btn_goto_roles.clicked.connect(goal_dialog.show_role_assignments)
        self.btn_goto_providers = QPushButton('Sağlayıcı ve Hesap Yönetimi…')
        self.btn_goto_providers.setProperty('variant', 'nav')
        self.btn_goto_providers.clicked.connect(goal_dialog.show_provider_accounts)
        self.header_layout.addWidget(self.btn_goto_roles)
        self.header_layout.addWidget(self.btn_goto_providers)

        # --- Tab 1: Hedef, Amaç ve Yürütme Ortamı ---
        tab1 = QWidget()
        t1_lay = QVBoxLayout(tab1)
        t1_lay.setContentsMargins(12, 12, 12, 12)
        t1_lay.setSpacing(12)

        target_grp = QGroupBox('Hedef İkili ve Analiz Amacı')
        target_form = QFormLayout(target_grp)
        target_form.setSpacing(10)
        target_form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        target_row = QHBoxLayout()
        target_row.setSpacing(8)
        goal_dialog.target_edit.setPlaceholderText('Analiz edilecek PE (.exe/.dll) veya ELF dosyasının tam yolu')
        target_row.addWidget(goal_dialog.target_edit, 1)
        target_row.addWidget(goal_dialog.browse_target)
        self.copy_target_button = QPushButton('Yolu kopyala')
        self.copy_target_button.setToolTip('Hedef dosya yolunu panoya kopyalar.')
        self.copy_target_button.clicked.connect(
            lambda: QApplication.clipboard().setText(goal_dialog.target_edit.text().strip())
        )
        target_row.addWidget(self.copy_target_button)
        target_form.addRow('Hedef PE / ELF:', target_row)

        goal_dialog.goal_edit.setPlaceholderText('Örn: Ana doğrulama fonksiyonunun davranışını ve dönüş değerlerini kanıtlarıyla incele')
        target_form.addRow('Analiz amacı:', goal_dialog.goal_edit)

        engine_row = QHBoxLayout()
        engine_row.setSpacing(8)
        goal_dialog.engine_edit.setPlaceholderText('Yerel REA analiz motoru yolu (uzak LAB seçiliyse gerekmez)')
        engine_row.addWidget(goal_dialog.engine_edit, 1)
        engine_row.addWidget(goal_dialog.browse_engine)
        target_form.addRow('REA motoru:', engine_row)
        t1_lay.addWidget(target_grp)

        env_grp = QGroupBox('Yürütme Ortamı (Yerel Motor / Uzak LAB / IDA MCP / x64dbg GUI)')
        env_lay = QVBoxLayout(env_grp)
        env_lay.setSpacing(10)
        lab_row = QHBoxLayout()
        lab_row.setSpacing(8)
        lab_row.addWidget(goal_dialog.lab_status, 1)
        lab_row.addWidget(goal_dialog.lab_choose)
        lab_row.addWidget(goal_dialog.lab_clear)
        env_lay.addLayout(lab_row)

        ida_form = QFormLayout()
        ida_form.setSpacing(8)
        ida_form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        ida_form.addRow('IDA fonksiyon / adres:', goal_dialog.ida_procedure)
        ida_form.addRow('', goal_dialog.ida_open)
        ida_form.addRow('', goal_dialog.x64dbg_gui_enable)
        env_lay.addLayout(ida_form)
        t1_lay.addWidget(env_grp)
        t1_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab1), 'Hedef, Amaç ve Ortam')

        # --- Tab 2: Görev Şartları, Sözleşme ve Araç Bütçesi ---
        tab2 = QWidget()
        t2_lay = QVBoxLayout(tab2)
        t2_lay.setContentsMargins(12, 12, 12, 12)
        t2_lay.setSpacing(12)

        contract_grp = QGroupBox('Görev Şartları (TaskContract)')
        c_lay = QVBoxLayout(contract_grp)
        c_lay.setSpacing(8)
        c_lay.addWidget(goal_dialog.task_form)
        c_lay.addWidget(goal_dialog.legacy_contract_group)
        t2_lay.addWidget(contract_grp)

        budget_grp = QGroupBox('Yerel Statik Araç Bütçesi ve İzinli Araçlar')
        b_lay = QVBoxLayout(budget_grp)
        b_lay.setSpacing(10)
        b_row = QHBoxLayout()
        b_row.setSpacing(10)
        b_row.addWidget(QLabel('Native statik çağrı üst sınırı:'))
        b_row.addWidget(goal_dialog.native_dispatch_spin)
        b_row.addWidget(goal_dialog._budget_note_label, 1)
        b_lay.addLayout(b_row)
        b_lay.addWidget(goal_dialog.tool_allowlist_group)
        t2_lay.addWidget(budget_grp)
        t2_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab2), 'Görev Şartları ve Araçlar')

        # --- Tab 3: Yetkiler, Güvenlik Sınırları ve Ön Hazırlık ---
        tab3 = QWidget()
        t3_lay = QVBoxLayout(tab3)
        t3_lay.setContentsMargins(12, 12, 12, 12)
        t3_lay.setSpacing(12)
        t3_lay.addWidget(goal_dialog.privilege_panel)
        t3_lay.addWidget(goal_dialog.codex_intervention_group)
        t3_lay.addWidget(goal_dialog.readiness_group)
        t3_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab3), 'Yetkiler ve Ön Hazırlık')

        # Keep scroll pages cleanly laid out whenever expandable sections toggle.
        goal_dialog.legacy_contract_group.toggled.connect(lambda _: self.refresh_scroll_pages())
        goal_dialog.tool_allowlist_group.toggled.connect(lambda _: self.refresh_scroll_pages())
        goal_dialog.privilege_panel.lab_advanced_attestation_checkbox.toggled.connect(lambda _: self.refresh_scroll_pages())

    def capture_snapshot(self) -> dict:
        g = self.goal_dialog
        tf_rows = []
        for r in range(g.task_form.table.rowCount()):
            p_edit, a_edit = g.task_form.fields(r)
            tf_rows.append((p_edit.text(), a_edit.text()))
        return {
            'target': g.target_edit.text(),
            'goal': g.goal_edit.text(),
            'engine': g.engine_edit.text(),
            'lab_selection': copy.deepcopy(g.lab_selection),
            'lab_ida_profile': copy.deepcopy(getattr(g, 'lab_ida_profile', None)),
            'lab_discovered_tools': copy.deepcopy(getattr(g, 'lab_discovered_tools', None)),
            'lab_x64dbg_gui': copy.deepcopy(getattr(g, 'lab_x64dbg_gui', None)),
            'lab_hypervisor': copy.deepcopy(getattr(g, 'lab_hypervisor', None)),
            'lab_guest_os': copy.deepcopy(getattr(g, 'lab_guest_os', None)),
            'lab_status_text': g.lab_status.text(),
            'ida_procedure': g.ida_procedure.text(),
            'ida_open': g.ida_open.isChecked(),
            'x64dbg_gui_enable': g.x64dbg_gui_enable.isChecked(),
            'contract_edit': g.contract_edit.text(),
            'legacy_contract_checked': g.legacy_contract_group.isChecked(),
            'native_dispatch': g.native_dispatch_spin.value(),
            'tool_allowlist_checked': g.tool_allowlist_group.isChecked(),
            'tool_checks': {k: cb.isChecked() for k, cb in g.tool_allowlist_checks.items()},
            'codex_checked': g.codex_intervention_box.isChecked(),
            'task_form_rows': tf_rows,
            'task_form_engine': g.task_form.engine.currentData(),
            'task_form_alts': {k: cb.isChecked() for k, cb in g.task_form.alternatives.items()},
        }

    def restore_snapshot(self, snap: dict) -> None:
        g = self.goal_dialog
        g.target_edit.setText(snap.get('target', ''))
        g.goal_edit.setText(snap.get('goal', ''))
        g.engine_edit.setText(snap.get('engine', ''))
        lab_sel = copy.deepcopy(snap.get('lab_selection'))
        lab_ida = copy.deepcopy(snap.get('lab_ida_profile'))
        lab_tools = copy.deepcopy(snap.get('lab_discovered_tools'))
        lab_x64 = copy.deepcopy(snap.get('lab_x64dbg_gui'))
        lab_hv = copy.deepcopy(snap.get('lab_hypervisor'))
        lab_gos = copy.deepcopy(snap.get('lab_guest_os'))
        if (
            g.lab_selection != lab_sel
            or getattr(g, 'lab_ida_profile', None) != lab_ida
            or getattr(g, 'lab_discovered_tools', None) != lab_tools
            or getattr(g, 'lab_x64dbg_gui', None) != lab_x64
            or getattr(g, 'lab_hypervisor', None) != lab_hv
            or getattr(g, 'lab_guest_os', None) != lab_gos
        ):
            g._set_lab(lab_sel, lab_ida, lab_tools, lab_x64, hypervisor=lab_hv, guest_os=lab_gos)
            if lab_sel is not None and snap.get('lab_status_text'):
                g.lab_status.setText(snap['lab_status_text'])
        g.ida_procedure.setText(snap.get('ida_procedure', ''))
        g.ida_open.setChecked(bool(snap.get('ida_open', False)))
        g.x64dbg_gui_enable.setChecked(bool(snap.get('x64dbg_gui_enable', False)))
        g.contract_edit.setText(snap.get('contract_edit', ''))
        g.legacy_contract_group.setChecked(bool(snap.get('legacy_contract_checked', False)))
        g.native_dispatch_spin.setValue(int(snap.get('native_dispatch', g.native_dispatch_spin.value())))
        g.tool_allowlist_group.setChecked(bool(snap.get('tool_allowlist_checked', False)))
        for k, val in (snap.get('tool_checks') or {}).items():
            if k in g.tool_allowlist_checks:
                g.tool_allowlist_checks[k].setChecked(bool(val))
        g.codex_intervention_box.setChecked(bool(snap.get('codex_checked', False)))
        # Restore TaskRequirementsForm cleanly
        g.task_form.loading = True
        try:
            g.task_form.table.setRowCount(0)
            rows = snap.get('task_form_rows') or [('', '')]
            for proc, arg in rows:
                g.task_form.add_row(proc, arg)
            idx = g.task_form.engine.findData(snap.get('task_form_engine', ''))
            g.task_form.engine.setCurrentIndex(max(0, idx))
            for k, val in (snap.get('task_form_alts') or {}).items():
                if k in g.task_form.alternatives:
                    g.task_form.alternatives[k].setChecked(bool(val))
        finally:
            g.task_form.loading = False
        g.task_form.changed()
        g._on_tool_permissions_changed()
        g._controls()
        self.refresh_scroll_pages()

    def validate_window(self) -> tuple[bool, str, QWidget | None, int | None]:
        g = self.goal_dialog
        target_str = g.target_edit.text().strip()
        if target_str:
            p = Path(target_str)
            if not p.is_file():
                return False, f'Hedef dosya bulunamadı: {target_str}', g.target_edit, 0
        if len(g.goal_edit.text().strip()) > 1500:
            return False, 'Analiz amacı en fazla 1500 karakter olabilir.', g.goal_edit, 0
        if g.x64dbg_gui_enable.isChecked() and g.lab_selection is None:
            return False, 'İnteraktif x64dbg GUI yalnızca seçilmiş Windows LAB ile kullanılabilir.', g.x64dbg_gui_enable, 0
        if g.x64dbg_gui_enable.isChecked() and g.ida_procedure.text().strip():
            return False, 'Modelsiz doğrudan IDA fonksiyon çağrısı ile interaktif x64dbg GUI birlikte seçilemez.', g.x64dbg_gui_enable, 0
        if g.contract_edit.text().strip() and g.task_form.has_requirements():
            return False, 'Görev şartları formu ile eski JSON sözleşmesi birlikte seçilemez; birini temizleyin.', g.contract_edit, 1
        if g.task_form.has_requirements():
            try:
                g.task_form.build('0' * 64)
            except Exception as exc:
                return False, f'Görev şartları geçersiz: {exc}', g.task_form.table, 1
        if g.tool_allowlist_group.isChecked():
            try:
                g.selected_allowed_tools()
            except ValueError as exc:
                return False, str(exc), g.tool_allowlist_group, 1
        return True, 'Analiz ayarları doğrulandı.', None, None


class RoleAssignmentsWindow(ManagedWorkspaceWindow):
    """Top-level window (b): Decision Roles (Planner/Analyst/Analyst-Review/Critic), Fallback, Assistant Engineer."""

    def __init__(self, goal_dialog, *, geometry_store: WorkspaceGeometryStore):
        super().__init__(
            goal_dialog,
            window_key='role_assignments',
            title='AnkaRe — Rol ve Model Atamaları (Planner · Analyst · Review · Critic)',
            geometry_store=geometry_store,
        )
        hdr_box = QVBoxLayout()
        hdr_box.setSpacing(2)
        hdr_title = QLabel('Rol ve Model Atamaları')
        hdr_title.setProperty('role', 'title')
        hdr_sub = QLabel(
            'Aktif statik karar akışı: Planner → Analyst → Analyst-Review → Critic. '
            'Manuel sabitleme, çağrı bütçesi, yedek sırası ve bağımsız Yardımcı Mühendis burada yönetilir.'
        )
        hdr_sub.setProperty('role', 'subtitle')
        hdr_sub.setWordWrap(True)
        hdr_box.addWidget(hdr_title)
        hdr_box.addWidget(hdr_sub)
        self.header_layout.addLayout(hdr_box, 1)

        self.provider_status_pill = QLabel('Sağlayıcılar: hazır')
        self.provider_status_pill.setProperty('pill', 'neutral')
        self.header_layout.addWidget(self.provider_status_pill)

        self.btn_goto_providers = QPushButton('Sağlayıcı ve Hesap Yönetimi…')
        self.btn_goto_providers.setProperty('variant', 'nav')
        self.btn_goto_providers.setToolTip('Antigravity hesap seçimi, resmi agy terminali, LM Studio/Ollama/ChatGPT/Gemini katalogları.')
        self.btn_goto_providers.clicked.connect(goal_dialog.show_provider_accounts)
        self.header_layout.addWidget(self.btn_goto_providers)

        # --- Tab 1: Karar Rolleri ---
        tab1 = QWidget()
        t1_lay = QVBoxLayout(tab1)
        t1_lay.setContentsMargins(12, 12, 12, 12)
        t1_lay.setSpacing(10)

        # Clean extension slot for future saved model profiles (hidden until registered; zero fake UI)
        self.role_presets_extension_host = QWidget()
        self.role_presets_extension_layout = QHBoxLayout(self.role_presets_extension_host)
        self.role_presets_extension_layout.setContentsMargins(0, 0, 0, 0)
        self.role_presets_extension_layout.setSpacing(8)
        self.role_presets_extension_host.setVisible(False)
        t1_lay.addWidget(self.role_presets_extension_host)

        t1_lay.addWidget(goal_dialog.role_panel, 1)
        self.tabs.addTab(make_vertical_scroll_page(tab1), 'Karar Rolleri (4 Aktif Rol)')

        # --- Tab 2: Yedek Sırası ve Eski Geçiş Politikası ---
        tab2 = QWidget()
        t2_lay = QVBoxLayout(tab2)
        t2_lay.setContentsMargins(12, 12, 12, 12)
        t2_lay.setSpacing(12)

        if hasattr(goal_dialog.role_panel, 'fallback_section'):
            t2_lay.addWidget(goal_dialog.role_panel.fallback_section)

        per_role_fb_card = QFrame()
        per_role_fb_card.setProperty('card', 'true')
        pr_lay = QHBoxLayout(per_role_fb_card)
        pr_lay.setContentsMargins(12, 10, 12, 10)
        pr_lay.setSpacing(10)
        pr_lbl = QLabel(
            'Rol bazlı sıralı yedek tercihleri: her aktif rol (planner, analyst, analyst-review, critic) için en fazla 3 aday '
            'tanımlayabilirsiniz. Otomatik geçiş yalnızca yukarıdaki onay kutusu açıkça işaretlendiğinde devreye girer.'
        )
        pr_lbl.setWordWrap(True)
        pr_lbl.setTextFormat(Qt.PlainText)
        self.per_role_fallback_trigger = QPushButton('Rol bazlı yedek tercihlerini düzenle…')
        self.per_role_fallback_trigger.clicked.connect(goal_dialog.role_panel.edit_role_fallback_preferences)
        pr_lay.addWidget(pr_lbl, 1)
        pr_lay.addWidget(self.per_role_fallback_trigger)
        t2_lay.addWidget(per_role_fb_card)

        legacy_routing_grp = QGroupBox('Eski Tek-Model Kontrollü Geçiş Politikası (Rol Atamaları Kapalıyken)')
        lr_lay = QVBoxLayout(legacy_routing_grp)
        lr_lay.setSpacing(8)
        lr_btns = QHBoxLayout()
        lr_btns.setSpacing(8)
        lr_btns.addWidget(goal_dialog.policy_button)
        lr_btns.addWidget(goal_dialog.policy_clear)
        lr_btns.addStretch(1)
        lr_lay.addLayout(lr_btns)
        lr_lay.addWidget(goal_dialog.policy_summary)
        t2_lay.addWidget(legacy_routing_grp)
        t2_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab2), 'Yedek Sırası ve Geçiş Politikası')

        # --- Tab 3: Yardımcı Mühendis (Assistant Engineer) ---
        tab3 = QWidget()
        t3_lay = QVBoxLayout(tab3)
        t3_lay.setContentsMargins(12, 12, 12, 12)
        t3_lay.setSpacing(12)
        t3_lay.addWidget(goal_dialog.engineer_group)
        t3_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab3), 'Yardımcı Mühendis')

        goal_dialog.engineer_mode_combo.currentIndexChanged.connect(lambda _: self.refresh_scroll_pages())
        goal_dialog.engineer_project_kind_combo.currentIndexChanged.connect(lambda _: self.refresh_scroll_pages())

    def register_role_preset_widget(self, widget: QWidget) -> None:
        """Extension hook for future saved role/model profile selectors (Phase 1D+)."""
        self.role_presets_extension_layout.addWidget(widget)
        self.role_presets_extension_host.setVisible(True)

    def set_locked_state(self, locked: bool, reason: str = '') -> None:
        super().set_locked_state(locked, reason)
        self.per_role_fallback_trigger.setEnabled(not locked)

    def refresh_view(self) -> None:
        rp = self.goal_dialog.role_panel
        cat_count = len(rp.catalog)
        exp = rp.selected_antigravity_account()
        ag_st = rp.antigravity_state() or {}
        if exp is not None and ag_st.get('account_match') is False:
            self.provider_status_pill.setText('Antigravity: UYUŞMAZLIK')
            self.provider_status_pill.setProperty('pill', 'error')
        elif cat_count:
            self.provider_status_pill.setText(f'Katalog: {cat_count} model hazır')
            self.provider_status_pill.setProperty('pill', 'ok')
        else:
            self.provider_status_pill.setText('Katalog: henüz listelenmedi')
            self.provider_status_pill.setProperty('pill', 'warn')
        self.provider_status_pill.style().unpolish(self.provider_status_pill)
        self.provider_status_pill.style().polish(self.provider_status_pill)

    def capture_snapshot(self) -> dict:
        g = self.goal_dialog
        rp = g.role_panel
        roles_snap = {}
        for role, row in rp.rows.items():
            roles_snap[role] = {
                'mode': row['mode'].currentData(),
                'provider': row['provider'].currentData(),
                'model': row['model'].currentData(),
                'thinking': row['thinking'].currentData(),
                'calls': row['calls'].value(),
                'pin': row['pin'].isChecked(),
                'authority': row['authority'].isChecked(),
                'context_opt': row['context_opt'].currentData(),
            }
        return {
            'enabled_box': rp.enabled_box.isChecked(),
            'user_role_override': g._user_role_enabled_override,
            'roles': roles_snap,
            'auto_fallback': rp.auto_fallback.isChecked(),
            'fallback_slots': [c.currentData() for c in rp.fallback_slots],
            'role_fallback_preferences': copy.deepcopy(rp.role_fallback_preferences),
            'routing_policy': copy.deepcopy(g.routing_policy),
            'policy_summary_text': g.policy_summary.text(),
            'engineer_mode': g.engineer_mode_combo.currentData(),
            'engineer_provider': g.engineer_provider_combo.currentData(),
            'engineer_model': g.engineer_model_combo.currentData(),
            'engineer_max_inv': g.engineer_max_invocations_spin.value(),
            'engineer_max_act': g.engineer_max_actions_spin.value(),
            'engineer_ops': {k: cb.isChecked() for k, cb in g.engineer_ops_checks.items()},
            'engineer_project_kind': g.engineer_project_kind_combo.currentData(),
            'engineer_confirm_dev': g.engineer_confirm_dev_box.isChecked(),
            'engineer_source_root': g.engineer_source_root_edit.text(),
            'engineer_allowed_files': g.engineer_allowed_files_edit.text(),
        }

    def restore_snapshot(self, snap: dict) -> None:
        g = self.goal_dialog
        rp = g.role_panel
        g._programmatic_role_enable = True
        try:
            rp.enabled_box.setChecked(bool(snap.get('enabled_box', False)))
        finally:
            g._programmatic_role_enable = False
        g._user_role_enabled_override = snap.get('user_role_override')
        for role, rdata in (snap.get('roles') or {}).items():
            if role not in rp.rows:
                continue
            row = rp.rows[role]
            row['pin'].blockSignals(True)
            row['pin'].setChecked(bool(rdata.get('pin', False)))
            row['pin'].blockSignals(False)
            row['authority'].blockSignals(True)
            row['authority'].setChecked(bool(rdata.get('authority', False)))
            row['authority'].blockSignals(False)
            row['calls'].blockSignals(True)
            row['calls'].setValue(int(rdata.get('calls', 2)))
            row['calls'].blockSignals(False)
            m_idx = row['mode'].findData(rdata.get('mode', 'default'))
            row['mode'].blockSignals(True)
            row['mode'].setCurrentIndex(max(0, m_idx))
            row['mode'].blockSignals(False)
            p_idx = row['provider'].findData(rdata.get('provider', 'lmstudio'))
            row['provider'].blockSignals(True)
            row['provider'].setCurrentIndex(max(0, p_idx))
            row['provider'].blockSignals(False)
            rp._models(role, rdata.get('model'))
            t_idx = row['thinking'].findData(rdata.get('thinking'))
            if t_idx >= 0:
                row['thinking'].blockSignals(True)
                row['thinking'].setCurrentIndex(t_idx)
                row['thinking'].blockSignals(False)
            c_idx = row['context_opt'].findData(rdata.get('context_opt'))
            if c_idx >= 0:
                row['context_opt'].blockSignals(True)
                row['context_opt'].setCurrentIndex(c_idx)
                row['context_opt'].blockSignals(False)
        rp.role_fallback_preferences = copy.deepcopy(snap.get('role_fallback_preferences') or rp.role_fallback_preferences)
        rp.auto_fallback.blockSignals(True)
        rp.auto_fallback.setChecked(bool(snap.get('auto_fallback', False)))
        rp.auto_fallback.blockSignals(False)
        for combo, key in zip(rp.fallback_slots, snap.get('fallback_slots') or ()):
            combo.blockSignals(True)
            idx = combo.findData(key) if key is not None else 0
            combo.setCurrentIndex(idx if idx >= 0 else 0)
            combo.blockSignals(False)
        rp._refresh_role_capabilities()
        rp._update_notice()

        # Restore legacy routing policy cleanly (handles both full policies and synthetic pre-set dicts)
        rp_pol = copy.deepcopy(snap.get('routing_policy'))
        if g.routing_policy != rp_pol:
            if rp_pol is None:
                g.set_policy(None)
            else:
                try:
                    g.set_policy(rp_pol)
                except (ValueError, TypeError, KeyError):
                    g.routing_policy = rp_pol
                    g.policy_summary.setText(snap.get('policy_summary_text', ''))
                    g.cloud_model.setEnabled(False)

        # Restore Assistant Engineer setup
        idx_em = g.engineer_mode_combo.findData(snap.get('engineer_mode'))
        g.engineer_mode_combo.blockSignals(True)
        g.engineer_mode_combo.setCurrentIndex(max(0, idx_em))
        g.engineer_mode_combo.blockSignals(False)
        idx_ep = g.engineer_provider_combo.findData(snap.get('engineer_provider'))
        g.engineer_provider_combo.blockSignals(True)
        g.engineer_provider_combo.setCurrentIndex(max(0, idx_ep))
        g.engineer_provider_combo.blockSignals(False)
        g._populate_engineer_models(selected_key=snap.get('engineer_model'))
        g.engineer_max_invocations_spin.setValue(int(snap.get('engineer_max_inv', g.engineer_max_invocations_spin.value())))
        g.engineer_max_actions_spin.setValue(int(snap.get('engineer_max_act', g.engineer_max_actions_spin.value())))
        for k, val in (snap.get('engineer_ops') or {}).items():
            if k in g.engineer_ops_checks:
                g.engineer_ops_checks[k].setChecked(bool(val))
        idx_pk = g.engineer_project_kind_combo.findData(snap.get('engineer_project_kind'))
        g.engineer_project_kind_combo.blockSignals(True)
        g.engineer_project_kind_combo.setCurrentIndex(max(0, idx_pk))
        g.engineer_project_kind_combo.blockSignals(False)
        g.engineer_confirm_dev_box.setChecked(bool(snap.get('engineer_confirm_dev', False)))
        g.engineer_source_root_edit.setText(snap.get('engineer_source_root', ''))
        g.engineer_allowed_files_edit.setText(snap.get('engineer_allowed_files', ''))
        g._on_engineer_setup_changed()
        g._controls()
        self.refresh_scroll_pages()

    def validate_window(self) -> tuple[bool, str, QWidget | None, int | None]:
        g = self.goal_dialog
        rp = g.role_panel
        if rp.enabled_box.isChecked() and (g.routing_policy is not None or g.cloud_model.text().strip()):
            return (
                False,
                'Rol bazlı sabit atamalar ile eski geçiş politikası veya eski bulut modeli birlikte kullanılamaz.',
                rp.enabled_box,
                0,
            )
        advisory_count = 0
        if rp.enabled_box.isChecked():
            det = rp.validate_local_setup_detailed()
            if not det['ok']:
                return False, 'Rol doğrulama hatası: ' + ' | '.join(det['blocking_issues'][:3]), rp.table, 0
            advisory_count = len(det['advisory_warnings'])
        from rea_engineer_gateway import (
            MODE_BOUNDED_ACTION as ENGINEER_MODE_BOUNDED,
            MODE_OFF as ENGINEER_MODE_OFF,
            MODE_SCOPED_CODE_EDIT as ENGINEER_MODE_SCOPED_EDIT,
        )
        eng_mode = g.engineer_mode_combo.currentData() or ENGINEER_MODE_OFF
        if eng_mode != ENGINEER_MODE_OFF:
            if g._selected_engineer_profile() is None:
                return False, 'Yardımcı Mühendis etkinleştirildi ancak seçili sağlayıcıda kullanılabilir model yok.', g.engineer_model_combo, 2
            if eng_mode == ENGINEER_MODE_BOUNDED and not g._selected_engineer_operations():
                return False, 'Yardımcı Mühendis sınırlı işlem modunda en az bir izinli işlem seçilmelidir.', g.engineer_ops_container, 2
            if eng_mode == ENGINEER_MODE_SCOPED_EDIT:
                if not g.engineer_source_root_edit.text().strip():
                    return False, 'Kapsamlı kaynak düzenleme için kaynak proje dizini seçilmelidir.', g.engineer_source_root_edit, 2
                if not g._selected_engineer_allowed_files():
                    return False, 'Kapsamlı kaynak düzenleme için en az bir izinli göreli dosya belirtilmelidir.', g.engineer_allowed_files_edit, 2
        if advisory_count:
            return (
                True,
                f'Rol, yedek ve Yardımcı Mühendis ayarları doğrulandı ({advisory_count} bilgilendirme uyarısı; başlatma engeli yok).',
                None,
                None,
            )
        return True, 'Rol, yedek ve Yardımcı Mühendis ayarları doğrulandı.', None, None


class ProviderAccountsWindow(ManagedWorkspaceWindow):
    """Top-level window (c): Antigravity Accounts & CLI Session, Local/Cloud Providers, Health."""

    def __init__(self, goal_dialog, *, geometry_store: WorkspaceGeometryStore):
        super().__init__(
            goal_dialog,
            window_key='provider_accounts',
            title='AnkaRe — Sağlayıcı ve Hesap Yönetimi (Antigravity · Yerel · Bulut)',
            geometry_store=geometry_store,
        )
        hdr_box = QVBoxLayout()
        hdr_box.setSpacing(2)
        hdr_title = QLabel('Sağlayıcı ve Hesap Yönetimi (Otonom Analiz)')
        hdr_title.setProperty('role', 'title')
        hdr_sub = QLabel(
            'Antigravity CLI hesap seçimi/oturum doğrulama/resmi terminal, LM Studio, Ollama, ChatGPT OAuth ve Gemini REST API. '
            'Not: Ana penceredeki Electra AI Copilot sohbet sağlayıcısı ayrıdır.'
        )
        hdr_sub.setProperty('role', 'subtitle')
        hdr_sub.setWordWrap(True)
        hdr_box.addWidget(hdr_title)
        hdr_box.addWidget(hdr_sub)
        self.header_layout.addLayout(hdr_box, 1)

        self.btn_goto_roles = QPushButton('Rol ve Model Atamaları…')
        self.btn_goto_roles.setProperty('variant', 'nav')
        self.btn_goto_roles.clicked.connect(goal_dialog.show_role_assignments)
        self.header_layout.addWidget(self.btn_goto_roles)

        rp = goal_dialog.role_panel

        # --- Tab 1: Antigravity Hesap ve CLI Oturumu (Default Open Tab!) ---
        tab1 = QWidget()
        t1_lay = QVBoxLayout(tab1)
        t1_lay.setContentsMargins(12, 12, 12, 12)
        t1_lay.setSpacing(12)

        # Prominent visual expected-vs-observed card
        self.ag_summary_card = QFrame()
        self.ag_summary_card.setProperty('card', 'true')
        ag_grid = QGridLayout(self.ag_summary_card)
        ag_grid.setContentsMargins(14, 12, 14, 12)
        ag_grid.setHorizontalSpacing(12)
        ag_grid.setVerticalSpacing(6)

        lbl_k1 = QLabel('Beklenen Hesap (Manuel Seçim):')
        lbl_k1.setProperty('role', 'key')
        self.ag_expected_value = ElidedLabel('SEÇİLMEDİ (canlı sevk engelli)', mode=Qt.ElideRight)
        self.ag_expected_value.setProperty('role', 'value')

        lbl_k2 = QLabel('Gözlenen Aktif agy CLI Oturumu:')
        lbl_k2.setProperty('role', 'key')
        self.ag_observed_value = ElidedLabel('Doğrulanmadı (henüz taranmadı)', mode=Qt.ElideRight)
        self.ag_observed_value.setProperty('role', 'value')

        lbl_k3 = QLabel('Oturum Eşleşme Durumu:')
        lbl_k3.setProperty('role', 'key')
        self.ag_status_badge = QLabel('HESAP SEÇİLMEDİ')
        self.ag_status_badge.setProperty('pill', 'warn')
        badge_wrap = QHBoxLayout()
        badge_wrap.setContentsMargins(0, 0, 0, 0)
        badge_wrap.addWidget(self.ag_status_badge)
        badge_wrap.addStretch(1)

        ag_grid.addWidget(lbl_k1, 0, 0)
        ag_grid.addWidget(self.ag_expected_value, 0, 1)
        ag_grid.addWidget(lbl_k2, 1, 0)
        ag_grid.addWidget(self.ag_observed_value, 1, 1)
        ag_grid.addWidget(lbl_k3, 2, 0)
        ag_grid.addLayout(badge_wrap, 2, 1)
        ag_grid.setColumnStretch(1, 1)
        t1_lay.addWidget(self.ag_summary_card)

        # Host the real RolePanel Antigravity section (SSOT!)
        if hasattr(rp, 'antigravity_section'):
            t1_lay.addWidget(rp.antigravity_section)

        ag_cat_card = QFrame()
        ag_cat_card.setProperty('card', 'true')
        ag_cat_lay = QHBoxLayout(ag_cat_card)
        ag_cat_lay.setContentsMargins(12, 10, 12, 10)
        ag_cat_lay.setSpacing(10)
        ag_cat_note = QLabel(
            'Antigravity model listesi (0 inference çağrısı): resmi agy CLI v5 köprüsü üzerinden kullanılabilir '
            'Gemini/Claude karar modellerini rol seçicisine yükler. Hesap değişiklikleri ve resmi terminal eylemleri anında uygulanır.'
        )
        ag_cat_note.setWordWrap(True)
        ag_cat_note.setTextFormat(Qt.PlainText)
        ag_cat_lay.addWidget(ag_cat_note, 1)
        ag_cat_lay.addWidget(rp.antigravity_button)
        t1_lay.addWidget(ag_cat_card)
        t1_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab1), 'Antigravity Hesap ve Oturum')

        # --- Tab 2: Yerel ve Bulut Sağlayıcılar ---
        tab2 = QWidget()
        t2_lay = QVBoxLayout(tab2)
        t2_lay.setContentsMargins(12, 12, 12, 12)
        t2_lay.setSpacing(12)

        local_grp = QGroupBox('Yerel Sağlayıcılar (LM Studio · Ollama)')
        local_lay = QVBoxLayout(local_grp)
        local_lay.setSpacing(10)
        local_form = QFormLayout()
        local_form.setSpacing(8)
        local_form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        local_form.addRow('Varsayılan yerel sağlayıcı:', goal_dialog.provider)
        local_form.addRow('Yerel sunucu adresi:', goal_dialog.base)
        local_form.addRow('Varsayılan model kimliği:', goal_dialog.model)
        local_lay.addLayout(local_form)
        local_btns = QHBoxLayout()
        local_btns.setSpacing(8)
        local_btns.addWidget(rp.refresh_button)
        local_btns.addWidget(rp.ollama_button)
        local_btns.addStretch(1)
        local_lay.addLayout(local_btns)
        local_lay.addWidget(rp.allow_ollama_load)
        t2_lay.addWidget(local_grp)

        cloud_grp = QGroupBox('Bulut Sağlayıcılar (ChatGPT OAuth · Gemini REST API)')
        cloud_lay = QVBoxLayout(cloud_grp)
        cloud_lay.setSpacing(10)
        c_row1 = QHBoxLayout()
        c_row1.setSpacing(8)
        c_row1.addWidget(rp.chatgpt_button)
        c_row1.addWidget(rp.auth_button)
        c_row1.addWidget(rp.proof_button)
        c_row1.addStretch(1)
        cloud_lay.addLayout(c_row1)

        c_row2 = QHBoxLayout()
        c_row2.setSpacing(8)
        c_row2.addWidget(rp.gemini_button)
        c_row2.addStretch(1)
        cloud_lay.addLayout(c_row2)

        legacy_cloud_form = QFormLayout()
        legacy_cloud_form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        legacy_cloud_form.addRow('Eski tek-model ChatGPT yedeği (isteğe bağlı):', goal_dialog.cloud_model)
        cloud_lay.addLayout(legacy_cloud_form)
        t2_lay.addWidget(cloud_grp)

        consent_grp = QGroupBox('Bulut Veri Aktarım İzinleri (Antigravity · ChatGPT · Gemini İçin Ortak)')
        consent_lay = QVBoxLayout(consent_grp)
        consent_lay.setSpacing(6)
        consent_note = QLabel(
            'Bulut modellerine (Antigravity, ChatGPT OAuth, Gemini API) veri gönderimi varsayılan KAPALIDIR. '
            'Yalnız açıkça işaretlediğiniz kapsam aktarılır.'
        )
        consent_note.setWordWrap(True)
        consent_note.setTextFormat(Qt.PlainText)
        consent_lay.addWidget(consent_note)
        consent_lay.addWidget(rp.goal_grant)
        consent_lay.addWidget(rp.scope_grant)
        consent_lay.addWidget(rp.excerpt_grant)
        t2_lay.addWidget(consent_grp)

        # Programmatic Phase 1D extension container (hidden until a Dynamic API section is registered; zero fake UI)
        self.dynamic_provider_extension_host = QWidget()
        self.dynamic_provider_extension_layout = QVBoxLayout(self.dynamic_provider_extension_host)
        self.dynamic_provider_extension_layout.setContentsMargins(0, 0, 0, 0)
        self.dynamic_provider_extension_layout.setSpacing(10)
        self.dynamic_provider_extension_host.setVisible(False)
        t2_lay.addWidget(self.dynamic_provider_extension_host)
        t2_lay.addStretch(1)
        self.tabs.addTab(make_vertical_scroll_page(tab2), 'Yerel ve Bulut Sağlayıcılar')

        # --- Tab 3: Sağlayıcı Sağlığı ve Kimlik Özeti (Salt-Okunur · 0 Çağrı) ---
        tab3 = QWidget()
        t3_lay = QVBoxLayout(tab3)
        t3_lay.setContentsMargins(12, 12, 12, 12)
        t3_lay.setSpacing(10)
        health_hdr = QHBoxLayout()
        health_hdr.setSpacing(8)
        health_note = QLabel(
            'Salt-okunur yerel özet: sıfır ağ çağrısı, sıfır inference, sıfır sır/token gösterimi.'
        )
        health_note.setWordWrap(True)
        health_note.setTextFormat(Qt.PlainText)
        self.refresh_health_summary_btn = QPushButton('Özeti yenile (0 çağrı)')
        self.refresh_health_summary_btn.clicked.connect(self.refresh_view)
        health_hdr.addWidget(health_note, 1)
        health_hdr.addWidget(self.refresh_health_summary_btn)
        health_hdr.addWidget(rp.provider_health_button)
        t3_lay.addLayout(health_hdr)
        self.health_summary_text = QPlainTextEdit()
        self.health_summary_text.setReadOnly(True)
        t3_lay.addWidget(self.health_summary_text, 1)
        self.tabs.addTab(tab3, 'Sağlayıcı Sağlığı ve Kimlik')

        # --- Tab 4 (Phase 1D Extension Hook): Generic Dynamic OpenAI-Compatible API Providers ---
        from rehkc_api_provider_panel import ApiProviderManagementPanel
        self.api_provider_panel = ApiProviderManagementPanel(
            self,
            registry=getattr(rp, '_api_provider_registry', None),
            registry_dir=getattr(rp, '_api_provider_registry_dir', None),
            transfer_grants_provider=rp._transfer_grants,
        )
        self.api_provider_panel.registryChanged.connect(goal_dialog._on_api_provider_registry_changed)
        self.api_provider_tab_index = self.register_provider_tab(
            'API Sağlayıcıları (OpenAI-Uyumlu)',
            self.api_provider_panel,
        )

    def set_locked_state(self, locked: bool, reason: str = '') -> None:
        super().set_locked_state(locked, reason)
        if hasattr(self, 'api_provider_panel'):
            self.api_provider_panel.set_locked(self._locked)

    def register_provider_section(self, widget: QWidget) -> None:
        """Extension hook for Phase 1D Dynamic API Provider sections (INTERFACE-CONTRACT-1D-1E)."""
        self.dynamic_provider_extension_layout.addWidget(widget)
        self.dynamic_provider_extension_host.setVisible(True)

    def register_provider_tab(self, title: str, widget: QWidget) -> int:
        """Extension hook to add a dedicated tab (e.g. OpenAI-compatible API providers in Phase 1D)."""
        return self.tabs.addTab(make_vertical_scroll_page(widget), title)

    def refresh_view(self) -> None:
        if hasattr(self, 'api_provider_panel'):
            self.api_provider_panel.refresh_from_registry()
        rp = self.goal_dialog.role_panel
        from rea_antigravity_accounts import format_account_display

        exp = rp.selected_antigravity_account()
        st = rp.antigravity_state()
        self.ag_expected_value.setText(format_account_display(exp) if exp is not None else 'SEÇİLMEDİ (canlı sevk engelli)')

        if st is None:
            self.ag_observed_value.setText('Doğrulanmadı (henüz taranmadı)')
            if exp is None:
                badge_txt, badge_pill = 'HESAP SEÇİLMEDİ', 'warn'
            else:
                badge_txt, badge_pill = 'DOĞRULAMA GEREKLİ (0 çağrı)', 'warn'
        else:
            obs_st = st.get('status', 'unprobed')
            obs_masked = st.get('account_masked')
            obs_sha = st.get('account_sha256')
            if obs_st == 'reprobe_required':
                self.ag_observed_value.setText('Yeniden doğrulama gerekli (terminal akışı açıldı)')
                badge_txt, badge_pill = 'YENİDEN DOĞRULAMA GEREKLİ', 'warn'
            elif obs_st == 'auth_required':
                self.ag_observed_value.setText('Oturum kapalı (resmi agy girişi gerekli)')
                badge_txt, badge_pill = 'OTURUM KAPALI', 'error'
            elif obs_st == 'quota_exhausted':
                self.ag_observed_value.setText('Kota sınırında (HTTP 429 RESOURCE_EXHAUSTED)')
                badge_txt, badge_pill = 'KOTA SINIRI (429)', 'error'
            elif not st.get('account_verified') or not obs_sha:
                self.ag_observed_value.setText(f"Doğrulanamadı ({st.get('account_status', obs_st)})")
                badge_txt, badge_pill = 'DOĞRULANAMADI (ENGELLİ)', 'error'
            else:
                reg_match = rp.antigravity_account_store.find_by_sha256(obs_sha)
                if reg_match is not None:
                    self.ag_observed_value.setText(format_account_display(reg_match))
                else:
                    self.ag_observed_value.setText(f'Kayıtsız CLI hesabı: {obs_masked} (#{obs_sha[:10]})')
                if exp is None:
                    badge_txt, badge_pill = 'HESAP SEÇİLMEDİ', 'warn'
                elif obs_sha == exp['account_sha256']:
                    badge_txt, badge_pill = 'EŞLEŞTİ (HAZIR)', 'ok'
                else:
                    badge_txt, badge_pill = 'UYUŞMAZLIK (ENGELLİ)', 'error'

        self.ag_status_badge.setText(badge_txt)
        self.ag_status_badge.setProperty('pill', badge_pill)
        self.ag_status_badge.style().unpolish(self.ag_status_badge)
        self.ag_status_badge.style().polish(self.ag_status_badge)

        try:
            health = rp.provider_health_snapshot()
            self.health_summary_text.setPlainText(rp._format_provider_health_text(health))
        except Exception as exc:
            self.health_summary_text.setPlainText(f'Sağlayıcı özeti okunamadı: {exc}')

    def capture_snapshot(self) -> dict:
        g = self.goal_dialog
        rp = g.role_panel
        return {
            'provider': g.provider.currentText(),
            'base': g.base.text(),
            'model': g.model.text(),
            'model_user_edited': bool(getattr(g, '_model_user_edited', False)),
            'local_provider_state': copy.deepcopy(getattr(g, '_local_provider_state', None)),
            'current_local_provider': getattr(g, '_current_local_provider', g.provider.currentText()),
            'cloud_model': g.cloud_model.text(),
            'allow_ollama_load': rp.allow_ollama_load.isChecked(),
            'goal_grant': rp.goal_grant.isChecked(),
            'scope_grant': rp.scope_grant.isChecked(),
            'excerpt_grant': rp.excerpt_grant.isChecked(),
            'auth_directory': str(rp.auth_directory),
        }

    def restore_snapshot(self, snap: dict) -> None:
        g = self.goal_dialog
        rp = g.role_panel
        if isinstance(snap.get('local_provider_state'), dict):
            g._local_provider_state = copy.deepcopy(snap['local_provider_state'])
        g._current_local_provider = snap.get('current_local_provider', snap.get('provider', 'lmstudio'))
        g.provider.blockSignals(True)
        g.provider.setCurrentText(snap.get('provider', 'lmstudio'))
        g.provider.blockSignals(False)
        g.base.setText(snap.get('base', 'http://127.0.0.1:1234'))
        g._set_model_text_programmatic(snap.get('model', ''))
        g._model_user_edited = bool(snap.get('model_user_edited', False))
        g.cloud_model.setText(snap.get('cloud_model', ''))
        rp.allow_ollama_load.setChecked(bool(snap.get('allow_ollama_load', False)))
        rp.goal_grant.setChecked(bool(snap.get('goal_grant', False)))
        rp.scope_grant.setChecked(bool(snap.get('scope_grant', False)))
        rp.excerpt_grant.setChecked(bool(snap.get('excerpt_grant', False)))
        if snap.get('auth_directory'):
            rp.auth_directory = Path(snap['auth_directory'])
        rp._refresh_role_capabilities()
        rp._update_notice()
        g._controls()
        self.refresh_scroll_pages()

    def validate_window(self) -> tuple[bool, str, QWidget | None, int | None]:
        g = self.goal_dialog
        from rea_model_adapter import LocalModelAdapter

        prov = g.provider.currentText()
        base = g.base.text().strip()
        try:
            LocalModelAdapter(prov, base, g.model.text().strip() or 'validation-check')
        except (ValueError, TypeError) as exc:
            return False, f'Geçersiz yerel sunucu adresi ({prov}): {exc}', g.base, 1
        if g.cloud_model.text().strip() and (g.routing_policy is not None or g.role_panel.enabled_box.isChecked()):
            return (
                False,
                'Eski tek-model ChatGPT yedeği, rol atamaları veya geçiş politikasıyla birlikte kullanılamaz.',
                g.cloud_model,
                1,
            )
        return True, 'Sağlayıcı ve aktarım izni ayarları doğrulandı.', None, None


class WorkspaceWarningsDialog(QDialog):
    """Resizable, keyboard-accessible detail window for the main workspace UYARI(n) badge."""

    def __init__(self, goal_dialog, *, geometry_store: WorkspaceGeometryStore | None = None):
        super().__init__(
            goal_dialog,
            Qt.Window | Qt.WindowMinimizeButtonHint | Qt.WindowMaximizeButtonHint | Qt.WindowCloseButtonHint,
        )
        self.goal_dialog = goal_dialog
        self.geometry_store = geometry_store
        self._allow_real_close = False
        self._warnings: list[dict] = []
        self.setWindowTitle('AnkaRe — Çalışma Alanı Uyarıları ve Başlatma Engelleri')
        self.setObjectName('workspace_warnings_dialog')
        self.setAccessibleName('Çalışma Alanı Uyarıları ve Başlatma Engelleri Penceresi')
        self.setStyleSheet(WORKSPACE_QSS)
        self.setMinimumSize(520, 340)
        self.resize(740, 480)

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        t_lbl = QLabel('Aktif Uyarılar ve Başlatma Engelleri')
        t_lbl.setProperty('role', 'title')
        self.summary_label = QLabel('Durum inceleniyor…')
        self.summary_label.setProperty('role', 'subtitle')
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextFormat(Qt.PlainText)
        title_box.addWidget(t_lbl)
        title_box.addWidget(self.summary_label)
        hdr.addLayout(title_box, 1)
        self.count_pill = QLabel('0')
        self.count_pill.setProperty('pill', 'ok')
        hdr.addWidget(self.count_pill)
        root.addLayout(hdr)

        self._list_host = QWidget()
        self._list_layout = QVBoxLayout(self._list_host)
        self._list_layout.setContentsMargins(4, 4, 4, 4)
        self._list_layout.setSpacing(8)
        self._list_layout.addStretch(1)
        self.scroll_area = make_vertical_scroll_page(self._list_host)
        root.addWidget(self.scroll_area, 1)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.refresh_button = QPushButton('Yenile (0 çağrı)')
        self.refresh_button.clicked.connect(lambda: self.goal_dialog._sync_workspace_views())
        footer.addWidget(self.refresh_button)
        footer.addStretch(1)
        self.close_button = QPushButton('Kapat')
        self.close_button.setProperty('variant', 'primary')
        self.close_button.clicked.connect(self.reject)
        footer.addWidget(self.close_button)
        root.addLayout(footer)

    def set_warnings(self, warnings: list[dict]) -> None:
        self._warnings = [dict(w) for w in (warnings or ())]
        while self._list_layout.count():
            it = self._list_layout.takeAt(0)
            w = it.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

        err_n = sum(1 for w in self._warnings if w.get('severity') == 'error')
        warn_n = len(self._warnings) - err_n
        if not self._warnings:
            self.summary_label.setText(
                'Aktif engel veya uyarı yok (0). Tüm mevcut yerel doğrulama kontrolleri temiz görünüyor.'
            )
            self.count_pill.setText('TEMİZ (0)')
            self.count_pill.setProperty('pill', 'ok')
            ok_card = QFrame()
            ok_card.setProperty('banner', 'ok')
            ok_lay = QVBoxLayout(ok_card)
            ok_lay.setContentsMargins(12, 10, 12, 10)
            ok_lay.setSpacing(6)
            ok_lbl = QLabel('Şu anda doğrulanmış bir engel veya uyarı bulunmuyor. İsterseniz doğrudan ilgili ayar penceresini açabilirsiniz.')
            ok_lbl.setWordWrap(True)
            ok_lbl.setTextFormat(Qt.PlainText)
            ok_lay.addWidget(ok_lbl)
            quick_row = QHBoxLayout()
            for lbl_txt, win_key, t_idx in (
                ('Analiz Ayarları…', 'analysis_settings', 0),
                ('Rol ve Model Atamaları…', 'role_assignments', 0),
                ('Sağlayıcı ve Hesap Yönetimi…', 'provider_accounts', 0),
            ):
                qb = QPushButton(lbl_txt)
                qb.setProperty('variant', 'nav')
                qb.clicked.connect(lambda _=False, wk=win_key, ti=t_idx: self._navigate(wk, ti))
                quick_row.addWidget(qb)
            quick_row.addStretch(1)
            ok_lay.addLayout(quick_row)
            self._list_layout.addWidget(ok_card)
        else:
            bits = []
            if err_n:
                bits.append(f'{err_n} kırmızı engel')
            if warn_n:
                bits.append(f'{warn_n} sarı uyarı')
            self.summary_label.setText(
                f"Toplam {len(self._warnings)} kayıt ({' · '.join(bits)}). "
                'İlgili ayar penceresine giderek kök nedeni doğrudan inceleyip düzeltebilirsiniz.'
            )
            self.count_pill.setText(f'UYARI ({len(self._warnings)})')
            self.count_pill.setProperty('pill', 'error' if err_n else 'warn')
            for idx, item in enumerate(self._warnings):
                sev = item.get('severity', 'warn')
                card = QFrame()
                card.setObjectName(f'warning_card_{idx}')
                card.setProperty('banner', 'error' if sev == 'error' else 'locked')
                c_lay = QVBoxLayout(card)
                c_lay.setContentsMargins(12, 8, 12, 8)
                c_lay.setSpacing(4)

                top_r = QHBoxLayout()
                top_r.setSpacing(8)
                sev_lbl = QLabel('ENGEL' if sev == 'error' else 'UYARI')
                sev_lbl.setProperty('pill', 'error' if sev == 'error' else 'warn')
                cat_lbl = QLabel(f"{item.get('category', 'Genel')} — {item.get('title', '')}")
                cat_lbl.setProperty('role', 'key')
                cat_lbl.setWordWrap(True)
                cat_lbl.setTextFormat(Qt.PlainText)
                top_r.addWidget(sev_lbl)
                top_r.addWidget(cat_lbl, 1)
                c_lay.addLayout(top_r)

                reason_lbl = QLabel(str(item.get('reason') or ''))
                reason_lbl.setWordWrap(True)
                reason_lbl.setTextFormat(Qt.PlainText)
                c_lay.addWidget(reason_lbl)

                act_row = QHBoxLayout()
                act_row.addStretch(1)
                act_btn = QPushButton(str(item.get('action_label') or 'İlgili ayara git…'))
                act_btn.setObjectName(f'warning_action_btn_{idx}')
                act_btn.setProperty('variant', 'nav')
                wk = item.get('target_window', 'provider_accounts')
                ti = item.get('target_tab', 0)
                act_btn.clicked.connect(lambda _=False, w_key=wk, t_i=ti: self._navigate(w_key, t_i))
                act_row.addWidget(act_btn)
                c_lay.addLayout(act_row)

                self._list_layout.addWidget(card)

        self._list_layout.addStretch(1)
        self.count_pill.style().unpolish(self.count_pill)
        self.count_pill.style().polish(self.count_pill)
        self.scroll_area.refresh_content_layout()

    def _navigate(self, target_window: str, target_tab: int | None) -> None:
        self.goal_dialog.navigate_to_settings(target_window, tab_index=target_tab)

    def show_and_focus(self) -> None:
        avail = _available_screen_geometry(self)
        clamped = clamp_rect_to_available(self.geometry(), avail, min_w=520, min_h=340)
        self.setGeometry(clamped)
        self.show()
        self.scroll_area.refresh_content_layout()
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def reject(self) -> None:
        self.hide()
        if hasattr(self.goal_dialog, 'summary_readiness_pill'):
            try:
                self.goal_dialog.summary_readiness_pill.setFocus()
            except RuntimeError:
                pass

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._allow_real_close:
            event.accept()
            return
        event.ignore()
        self.reject()

    def force_close_for_shutdown(self) -> None:
        self._allow_real_close = True
        self.close()
