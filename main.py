import sys
import ctypes
import os
import json
import re
import subprocess

# Must be set before QApplication/QtWebEngine initializes Chromium.
# GeForce NOW uses WebRTC for the interactive game stream.  Blocking every
# non-proxied UDP candidate prevents the stream from establishing and can
# produce error 0xC0F2220F even when ordinary HTTPS navigation works.  Keep
# Chromium's normal ICE policy so WebRTC can negotiate the media connection;
# the selected VPN/proxy still controls ordinary browser traffic.
os.environ.setdefault(
    "QTWEBENGINE_CHROMIUM_FLAGS",
    "--force-webrtc-ip-handling-policy=default "
    "--webrtc-ip-handling-policy=default "
    # The built-in Zapret proxy handles TCP; QUIC/HTTP3 would bypass it over UDP.
    "--disable-quic"
)

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QVBoxLayout, QWidget, 
    QLineEdit, QHBoxLayout, QPushButton, QDialog, QFormLayout, 
    QComboBox, QLabel, QMessageBox, QCheckBox, QPlainTextEdit,
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView, QMenu,
    QSlider
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEngineSettings, QWebEnginePage, QWebEngineScript
from PySide6.QtCore import QUrl, Qt, QThread, Signal, QTimer, QPoint
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtNetwork import QNetworkProxy, QAuthenticator
from vless_manager import parse_vless_uri, VlessService
from subscription_manager import SubscriptionManager, test_tcp_ping
from dpi_bypass import DpiBypassServer


class RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long)]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long),
                ("y", ctypes.c_long)]


class BrowserPage(QWebEnginePage):
    def __init__(self, profile, parent, window):
        super().__init__(profile, parent)
        self.browser_window = window
        self.featurePermissionRequested.connect(self.on_feature_permission_requested)
        self.fullScreenRequested.connect(self.on_fullscreen_requested)

    @staticmethod
    def _is_clipboard_feature(feature) -> bool:
        """Grant clipboard read/write so JS \"Copy\" buttons work on sites."""
        names = ("ClipboardReadWrite", "ClipboardRead", "ClipboardWrite", "ClipboardSanitizedWrite")
        for n in names:
            f = getattr(QWebEnginePage.Feature, n, None)
            if f is not None and feature == f:
                return True
        return False

    def createWindow(self, window_type):
        return self.browser_window.open_webengine_tab(window_type)

    def on_feature_permission_requested(self, security_origin, feature):
        if feature in (
            QWebEnginePage.Feature.MouseLock,
            QWebEnginePage.Feature.MediaAudioCapture,
            QWebEnginePage.Feature.MediaVideoCapture,
            QWebEnginePage.Feature.MediaAudioVideoCapture,
            QWebEnginePage.Feature.Geolocation,
            QWebEnginePage.Feature.Notifications,
        ) or self._is_clipboard_feature(feature):
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionGrantedByUser)
        else:
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionDeniedByUser)

    def on_fullscreen_requested(self, request):
        request.accept()
        if request.toggleOn():
            # Remember the normal window state so Escape/F11 can return to it.
            self.browser_window._fullscreen_was_maximized = self.browser_window.isMaximized()
            if hasattr(self.browser_window, "showFullScreen"):
                self.browser_window.showFullScreen()
        else:
            self.browser_window.exit_fullscreen()

    def javaScriptConsoleMessage(self, level, message, line_number, source_id):
        if "__AXELA_POINTER_LOCK_LOCKED__" in message:
            self.browser_window.lock_cursor(self.view())
        elif "__AXELA_POINTER_LOCK_UNLOCKED__" in message:
            self.browser_window.unlock_cursor()
        super().javaScriptConsoleMessage(level, message, line_number, source_id)


# Constants
WDA_EXCLUDEFROMCAPTURE = 0x00000011
GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_APPWINDOW = 0x00040000
user32 = ctypes.windll.user32

POINTER_LOCK_SCRIPT = r"""
(function () {
    if (window.__axelaPointerLockPatched) return;
    window.__axelaPointerLockPatched = true;
    const lockedMarker = '__AXELA_POINTER_LOCK_LOCKED__';
    const unlockedMarker = '__AXELA_POINTER_LOCK_UNLOCKED__';
    document.addEventListener('pointerlockchange', function () {
        if (document.pointerLockElement) {
            console.log(lockedMarker);
        } else {
            console.log(unlockedMarker);
        }
    });
    document.addEventListener('pointerlockerror', function () {
        console.log(unlockedMarker);
    });
})();
"""

class ProxyAuthDialog(QDialog):
    def __init__(self, proxy_host, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Proxy Authentication Required")
        self.resize(360, 180)
        layout = QFormLayout(self)

        info_label = QLabel(f"Proxy at <b>{proxy_host}</b> requires authentication:")
        info_label.setWordWrap(True)
        layout.addRow(info_label)

        self.user_input = QLineEdit()
        self.user_input.setPlaceholderText("Username / Login")
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QLineEdit.Password)

        layout.addRow("Username:", self.user_input)
        layout.addRow("Password:", self.password_input)

        self.show_password_cb = QCheckBox("Show password")
        self.show_password_cb.toggled.connect(
            lambda checked: self.password_input.setEchoMode(
                QLineEdit.Normal if checked else QLineEdit.Password
            )
        )
        layout.addRow("", self.show_password_cb)

        buttons_layout = QHBoxLayout()
        self.ok_btn = QPushButton("Log In")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)

        buttons_layout.addWidget(self.ok_btn)
        buttons_layout.addWidget(self.cancel_btn)
        layout.addRow(buttons_layout)

    def get_credentials(self):
        return self.user_input.text().strip(), self.password_input.text()


class ZapretExceptionsDialog(QDialog):
    def __init__(self, dpi_server, exceptions_file, parent=None):
        super().__init__(parent)
        self.dpi_server = dpi_server
        self.exceptions_file = exceptions_file
        self.setWindowTitle("Настройки Zapret — Разрешённые сайты")
        self.resize(520, 480)

        layout = QVBoxLayout(self)

        info = QLabel(
            "<b>Встроенный Zapret (без UAC, работает только в этом браузере)</b><br>"
            "Обходит блокировки YouTube, Discord и других сайтов методом фрагментации пакетов.<br><br>"
            "<b>Разрешённые сайты (исключения):</b><br>"
            "Для сайтов из списка ниже обход НЕ применяется (прямое подключение).<br>"
            "Указывайте домены по одному на строку (например: <code>sberbank.ru</code>, <code>gosuslugi.ru</code>):"
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        self.editor = QPlainTextEdit()
        if self.dpi_server:
            current = self.dpi_server.get_exceptions_list()
        else:
            current = []
            if self.exceptions_file and os.path.isfile(self.exceptions_file):
                try:
                    with open(self.exceptions_file, "r", encoding="utf-8") as f:
                        current = [l.strip() for l in f if l.strip() and not l.startswith("#")]
                except OSError:
                    pass
        self.editor.setPlainText("\n".join(current))
        layout.addWidget(self.editor)

        buttons_layout = QHBoxLayout()
        self.save_btn = QPushButton("Сохранить")
        self.save_btn.setStyleSheet("font-weight: bold; padding: 6px 14px;")
        self.save_btn.clicked.connect(self.save_and_close)
        self.cancel_btn = QPushButton("Отмена")
        self.cancel_btn.setStyleSheet("padding: 6px 14px;")
        self.cancel_btn.clicked.connect(self.reject)

        buttons_layout.addStretch()
        buttons_layout.addWidget(self.save_btn)
        buttons_layout.addWidget(self.cancel_btn)
        layout.addLayout(buttons_layout)

    def save_and_close(self):
        lines = [l.strip() for l in self.editor.toPlainText().splitlines() if l.strip()]
        if self.dpi_server:
            self.dpi_server.save_exceptions(lines)
        elif self.exceptions_file:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(self.exceptions_file)), exist_ok=True)
                with open(self.exceptions_file, "w", encoding="utf-8") as f:
                    for line in sorted(list(set(lines))):
                        f.write(f"{line}\n")
            except OSError:
                pass
        self.accept()


class PingWorker(QThread):
    ping_updated = Signal(str, object)
    all_done = Signal()

    def __init__(self, servers, parent=None):
        super().__init__(parent)
        self.servers = list(servers)
        self._stopped = False

    def run(self):
        from concurrent.futures import ThreadPoolExecutor
        def _ping(srv):
            if self._stopped:
                return
            ms = test_tcp_ping(srv["host"], srv["port"])
            srv["ping"] = ms
            self.ping_updated.emit(srv["id"], ms)

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_ping, self.servers))
        if not self._stopped:
            self.all_done.emit()

    def stop(self):
        self._stopped = True


class AddSubscriptionDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Добавить подписку (Happ / V2Ray)")
        self.resize(520, 240)
        self.created_sub = None

        layout = QVBoxLayout(self)

        info_label = QLabel("<b>Введите ссылку на подписку</b> (HTTP/HTTPS) или Base64-список ключей:")
        info_label.setWordWrap(True)
        layout.addWidget(info_label)

        url_layout = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://... или vless://...")
        self.paste_btn = QPushButton("Вставить")
        self.paste_btn.clicked.connect(self._paste_clipboard)
        url_layout.addWidget(self.url_input)
        url_layout.addWidget(self.paste_btn)
        layout.addLayout(url_layout)

        name_layout = QHBoxLayout()
        name_layout.addWidget(QLabel("Название подписки (опционально):"))
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Определится автоматически из подписки")
        name_layout.addWidget(self.name_input)
        layout.addLayout(name_layout)

        self.url_input.returnPressed.connect(self._on_add)
        self.name_input.returnPressed.connect(self._on_add)

        # Pre-fill from clipboard if it looks like a URL or proxy link
        clip = QApplication.clipboard().text().strip()
        if any(clip.startswith(p) for p in ("http://", "https://", "sub://", "vless://", "vmess://", "trojan://", "ss://")):
            self.url_input.setText(clip)
            self.url_input.selectAll()

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        btn_layout = QHBoxLayout()
        self.add_btn = QPushButton("Добавить подписку")
        self.add_btn.setStyleSheet("font-weight: bold; background-color: #28a745; color: white; padding: 6px 14px; border-radius: 4px;")
        self.add_btn.clicked.connect(self._on_add)
        self.cancel_btn = QPushButton("Отмена")
        self.cancel_btn.clicked.connect(self.reject)

        btn_layout.addStretch()
        btn_layout.addWidget(self.add_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addLayout(btn_layout)

    def _paste_clipboard(self):
        text = QApplication.clipboard().text().strip()
        if text:
            self.url_input.setText(text)

    def _on_add(self):
        text = self.url_input.text().strip()
        name = self.name_input.text().strip() or None
        if not text:
            QMessageBox.warning(self, "Ошибка", "Пожалуйста, введите URL подписки или список ключей.")
            return

        self.status_label.setText("<i>Загрузка и обработка серверов...</i>")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            mgr = SubscriptionManager.get_instance()
            if text.startswith("http://") or text.startswith("https://") or text.startswith("sub://"):
                ok, msg, sub = mgr.add_subscription_url(text, custom_name=name)
            else:
                ok, msg, sub = mgr.add_subscription_text(text, name=name or "Новая подписка")

            if ok:
                self.created_sub = sub
                self.accept()
            else:
                self.status_label.setText(f"<font color='red'><b>Ошибка:</b> {msg}</font>")
        except Exception as e:
            self.status_label.setText(f"<font color='red'><b>Ошибка:</b> {e}</font>")
        finally:
            QApplication.restoreOverrideCursor()


class VpnSettingsDialog(QDialog):
    def __init__(self, parent=None, config=None):
        super().__init__(parent)
        self.setWindowTitle("VPN / Прокси / Подписки Happ")
        self.resize(650, 480)
        self.config = config or {}
        self.sub_mgr = SubscriptionManager.get_instance()
        self.ping_worker = None
        self.result_mode = self.config.get("mode", "subscription")
        self.selected_server = None
        self.selected_sub_id = self.config.get("active_sub_id", "")

        main_layout = QVBoxLayout(self)

        self.tabs = QTabWidget()
        
        # Tab 1: Subscriptions & Servers (Happ style)
        self.sub_tab = QWidget()
        self._init_subscriptions_tab()
        self.tabs.addTab(self.sub_tab, "📋 Подписки и серверы")

        # Tab 2: Manual config
        self.manual_tab = QWidget()
        self._init_manual_tab()
        self.tabs.addTab(self.manual_tab, "⚙️ Ручная настройка")

        main_layout.addWidget(self.tabs)

        # Set initial tab
        if self.config.get("mode") == "manual" or not self.sub_mgr.subscriptions:
            if not self.sub_mgr.subscriptions and self.config.get("mode") != "manual":
                self.tabs.setCurrentIndex(0)
            else:
                self.tabs.setCurrentIndex(1)
        else:
            self.tabs.setCurrentIndex(0)

        # Populate subscriptions
        self._load_subscriptions_ui()

    def _init_subscriptions_tab(self):
        layout = QVBoxLayout(self.sub_tab)

        # Subscriptions toolbar
        top_layout = QHBoxLayout()
        top_layout.addWidget(QLabel("<b>Подписка:</b>"))
        self.sub_combo = QComboBox()
        self.sub_combo.currentIndexChanged.connect(self._on_sub_changed)
        top_layout.addWidget(self.sub_combo, 1)

        self.btn_add_sub = QPushButton("+ Добавить")
        self.btn_add_sub.setStyleSheet("font-weight: bold; color: #0066cc;")
        self.btn_add_sub.clicked.connect(self._on_add_sub_clicked)
        top_layout.addWidget(self.btn_add_sub)

        self.btn_update_sub = QPushButton("🔄 Обновить")
        self.btn_update_sub.clicked.connect(self._on_update_sub_clicked)
        top_layout.addWidget(self.btn_update_sub)

        self.btn_del_sub = QPushButton("🗑️")
        self.btn_del_sub.setToolTip("Удалить выбранную подписку")
        self.btn_del_sub.clicked.connect(self._on_delete_sub_clicked)
        top_layout.addWidget(self.btn_del_sub)

        layout.addLayout(top_layout)

        # Info banner
        self.sub_info_label = QLabel()
        self.sub_info_label.setStyleSheet("padding: 6px 10px; background-color: #f1f3f5; border-radius: 4px; font-size: 12px;")
        self.sub_info_label.setWordWrap(True)
        layout.addWidget(self.sub_info_label)

        # Search / Filter Bar
        search_layout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("🔍 Быстрый поиск по имени, типу или адресу...")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._filter_servers_table)
        search_layout.addWidget(self.search_input)
        layout.addLayout(search_layout)

        # Servers Table
        self.server_table = QTableWidget(0, 4)
        self.server_table.setHorizontalHeaderLabels(["Имя сервера", "Тип", "Адрес", "Пинг"])
        self.server_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.server_table.setColumnWidth(1, 80)
        self.server_table.setColumnWidth(2, 190)
        self.server_table.setColumnWidth(3, 90)
        self.server_table.verticalHeader().setVisible(False)
        self.server_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.server_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.server_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.server_table.setAlternatingRowColors(True)
        self.server_table.cellDoubleClicked.connect(self._on_server_double_clicked)
        self.server_table.itemSelectionChanged.connect(self._on_table_selection_changed)
        layout.addWidget(self.server_table)

        # Bottom buttons for subscription tab
        bottom_layout = QHBoxLayout()
        self.btn_ping = QPushButton("⚡ Проверить пинг")
        self.btn_ping.clicked.connect(self._start_ping)
        bottom_layout.addWidget(self.btn_ping)

        bottom_layout.addStretch()

        self.btn_connect_sub = QPushButton("🚀 Подключиться к выбранному")
        self.btn_connect_sub.setStyleSheet("font-weight: bold; background-color: #28a745; color: white; padding: 7px 16px; border-radius: 4px;")
        self.btn_connect_sub.setEnabled(False)
        self.btn_connect_sub.clicked.connect(self._on_connect_sub_clicked)
        bottom_layout.addWidget(self.btn_connect_sub)

        layout.addLayout(bottom_layout)

    def _init_manual_tab(self):
        layout = QVBoxLayout(self.manual_tab)

        type_layout = QHBoxLayout()
        type_layout.addWidget(QLabel("<b>Протокол / Тип:</b>"))
        self.type_combo = QComboBox()
        self.type_combo.addItems(["VLESS", "SOCKS5", "HTTP"])
        index = self.type_combo.findText(self.config.get("type", "VLESS"))
        if index >= 0:
            self.type_combo.setCurrentIndex(index)
        self.type_combo.currentIndexChanged.connect(self._on_manual_type_changed)
        type_layout.addWidget(self.type_combo)
        layout.addLayout(type_layout)

        # VLESS Container
        self.vless_container = QWidget()
        vless_layout = QVBoxLayout(self.vless_container)
        vless_layout.setContentsMargins(0, 5, 0, 0)
        
        vless_header = QHBoxLayout()
        vless_header.addWidget(QLabel("VLESS Key / URL:"))
        self.paste_vless_btn = QPushButton("Вставить из буфера")
        self.paste_vless_btn.clicked.connect(self._paste_vless_clipboard)
        vless_header.addWidget(self.paste_vless_btn)
        vless_layout.addLayout(vless_header)

        self.vless_input = QPlainTextEdit(self.config.get("vless_key", ""))
        self.vless_input.setPlaceholderText("vless://uuid@host:port?security=reality&pbk=...#MyServer")
        self.vless_input.setMaximumHeight(85)
        self.vless_input.textChanged.connect(self._on_vless_changed)
        vless_layout.addWidget(self.vless_input)

        self.vless_info_label = QLabel()
        self.vless_info_label.setWordWrap(True)
        self.vless_info_label.setStyleSheet("padding: 6px; border-radius: 4px; background-color: #f1f3f5;")
        vless_layout.addWidget(self.vless_info_label)

        layout.addWidget(self.vless_container)

        # SOCKS5 / HTTP Container
        self.proxy_container = QWidget()
        proxy_form = QFormLayout(self.proxy_container)
        proxy_form.setContentsMargins(0, 5, 0, 0)

        self.host_input = QLineEdit(self.config.get("host", "127.0.0.1"))
        self.port_input = QLineEdit(str(self.config.get("port", "1080")))
        self.user_input = QLineEdit(self.config.get("user", ""))
        self.user_input.setPlaceholderText("Опционально (логин)")
        self.password_input = QLineEdit(self.config.get("password", ""))
        self.password_input.setPlaceholderText("Опционально (пароль)")
        self.password_input.setEchoMode(QLineEdit.Password)

        self.show_password_cb = QCheckBox("Показать пароль")
        self.show_password_cb.toggled.connect(
            lambda checked: self.password_input.setEchoMode(
                QLineEdit.Normal if checked else QLineEdit.Password
            )
        )
        self.host_input.textChanged.connect(self._on_host_changed)

        proxy_form.addRow("Хост / IP:", self.host_input)
        proxy_form.addRow("Порт:", self.port_input)
        proxy_form.addRow("Логин:", self.user_input)
        proxy_form.addRow("Пароль:", self.password_input)
        proxy_form.addRow("", self.show_password_cb)

        layout.addWidget(self.proxy_container)

        # Manual buttons
        btn_layout = QHBoxLayout()
        self.save_manual_btn = QPushButton("Сохранить и подключиться")
        self.save_manual_btn.setStyleSheet("font-weight: bold; background-color: #007bff; color: white; padding: 6px 14px; border-radius: 4px;")
        self.save_manual_btn.clicked.connect(self._on_save_manual_clicked)
        self.cancel_manual_btn = QPushButton("Отмена")
        self.cancel_manual_btn.clicked.connect(self.reject)

        btn_layout.addStretch()
        btn_layout.addWidget(self.save_manual_btn)
        btn_layout.addWidget(self.cancel_manual_btn)
        layout.addLayout(btn_layout)

        self._on_manual_type_changed()
        self._on_vless_changed()

    # --- Subscriptions Tab Logic ---
    def _load_subscriptions_ui(self):
        self.sub_combo.blockSignals(True)
        self.sub_combo.clear()
        
        subs = self.sub_mgr.subscriptions
        target_idx = 0
        for i, sub in enumerate(subs):
            srv_count = len(sub.get("servers", []))
            self.sub_combo.addItem(f"{sub['name']} ({srv_count} серв.)", sub["id"])
            if sub["id"] == self.selected_sub_id:
                target_idx = i

        self.sub_combo.blockSignals(False)

        if subs:
            self.sub_combo.setCurrentIndex(target_idx)
            self._on_sub_changed(target_idx)
            self.btn_update_sub.setEnabled(bool(subs[target_idx].get("url")))
            self.btn_del_sub.setEnabled(True)
        else:
            self.sub_info_label.setText("<i>Нет добавленных подписок. Нажмите «+ Добавить», чтобы вставить ссылку Happ или список серверов.</i>")
            self.server_table.setRowCount(0)
            self.btn_update_sub.setEnabled(False)
            self.btn_del_sub.setEnabled(False)
            self.btn_connect_sub.setEnabled(False)

    def _on_sub_changed(self, index):
        if index < 0 or index >= len(self.sub_mgr.subscriptions):
            return
        sub = self.sub_mgr.subscriptions[index]
        self.selected_sub_id = sub["id"]
        self.btn_update_sub.setEnabled(bool(sub.get("url")))

        # Update info banner
        u = sub.get("userinfo", {})
        info_parts = [f"<b>{sub['name']}</b>"]
        if u.get("total_gb"):
            info_parts.append(f"📊 Трафик: <b>{u.get('used_gb', 0)} GB</b> / {u.get('total_gb')} GB")
        elif u.get("used_gb"):
            info_parts.append(f"📊 Трафик: <b>{u.get('used_gb')} GB</b>")
        if u.get("expire_date"):
            info_parts.append(f"⏳ Истекает: <b>{u.get('expire_date')}</b>")
        if sub.get("updated_at"):
            info_parts.append(f"Обновлено: {sub['updated_at']}")

        self.sub_info_label.setText(" | ".join(info_parts))
        self._populate_servers_table(sub.get("servers", []))

    def _populate_servers_table(self, servers):
        self.server_table.setRowCount(len(servers))
        active_srv_id = self.config.get("active_server_id", "")
        selected_row = 0

        for row, srv in enumerate(servers):
            is_active = (srv["id"] == active_srv_id)
            if is_active:
                selected_row = row

            name_text = f"★ {srv['name']}" if is_active else srv['name']
            name_item = QTableWidgetItem(name_text)
            name_item.setData(Qt.UserRole, srv["id"])
            if is_active:
                font = name_item.font()
                font.setBold(True)
                name_item.setFont(font)
                name_item.setForeground(Qt.darkGreen)

            type_item = QTableWidgetItem(srv.get("type", "VLESS"))
            addr_item = QTableWidgetItem(f"{srv['host']}:{srv['port']}")

            ping_val = srv.get("ping")
            if ping_val is not None:
                ping_item = QTableWidgetItem(f"⚡ {ping_val} ms")
                if ping_val < 100:
                    ping_item.setForeground(Qt.darkGreen)
                elif ping_val < 250:
                    ping_item.setForeground(Qt.darkYellow)
                else:
                    ping_item.setForeground(Qt.red)
            else:
                ping_item = QTableWidgetItem("—")
                ping_item.setForeground(Qt.gray)

            self.server_table.setItem(row, 0, name_item)
            self.server_table.setItem(row, 1, type_item)
            self.server_table.setItem(row, 2, addr_item)
            self.server_table.setItem(row, 3, ping_item)

        if servers:
            self.server_table.selectRow(selected_row)
            self.btn_connect_sub.setEnabled(True)
        else:
            self.btn_connect_sub.setEnabled(False)

        if hasattr(self, "search_input") and self.search_input.text():
            self._filter_servers_table(self.search_input.text())

    def _filter_servers_table(self, query):
        query = query.strip().lower()
        for row in range(self.server_table.rowCount()):
            name = (self.server_table.item(row, 0).text() if self.server_table.item(row, 0) else "").lower()
            stype = (self.server_table.item(row, 1).text() if self.server_table.item(row, 1) else "").lower()
            addr = (self.server_table.item(row, 2).text() if self.server_table.item(row, 2) else "").lower()
            matches = (not query) or (query in name) or (query in stype) or (query in addr)
            self.server_table.setRowHidden(row, not matches)

    def _on_table_selection_changed(self):
        row = self.server_table.currentRow()
        if row >= 0:
            sub = next((s for s in self.sub_mgr.subscriptions if s["id"] == self.selected_sub_id), None)
            if sub and row < len(sub.get("servers", [])):
                self.selected_server = sub["servers"][row]
                self.btn_connect_sub.setEnabled(True)
                return
        self.btn_connect_sub.setEnabled(False)

    def _on_server_double_clicked(self, row, col):
        sub = next((s for s in self.sub_mgr.subscriptions if s["id"] == self.selected_sub_id), None)
        if sub and row < len(sub.get("servers", [])):
            self.selected_server = sub["servers"][row]
            self.result_mode = "subscription"
            self.accept()

    def _on_connect_sub_clicked(self):
        row = self.server_table.currentRow()
        sub = next((s for s in self.sub_mgr.subscriptions if s["id"] == self.selected_sub_id), None)
        if sub and 0 <= row < len(sub.get("servers", [])):
            self.selected_server = sub["servers"][row]
            self.result_mode = "subscription"
            self.accept()
        else:
            QMessageBox.warning(self, "Выбор сервера", "Пожалуйста, выберите сервер из списка.")

    def _on_add_sub_clicked(self):
        dialog = AddSubscriptionDialog(self)
        if dialog.exec() == QDialog.Accepted and dialog.created_sub:
            self.selected_sub_id = dialog.created_sub["id"]
            self._load_subscriptions_ui()

    def _on_update_sub_clicked(self):
        if not self.selected_sub_id:
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            ok, msg = self.sub_mgr.update_subscription(self.selected_sub_id)
            if ok:
                self._load_subscriptions_ui()
                QMessageBox.information(self, "Обновление", msg)
            else:
                QMessageBox.warning(self, "Ошибка обновления", msg)
        finally:
            QApplication.restoreOverrideCursor()

    def _on_delete_sub_clicked(self):
        idx = self.sub_combo.currentIndex()
        if idx < 0:
            return
        sub = self.sub_mgr.subscriptions[idx]
        reply = QMessageBox.question(
            self, "Удаление подписки", 
            f"Вы уверены, что хотите удалить подписку «{sub['name']}»?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.sub_mgr.delete_subscription(sub["id"])
            self.selected_sub_id = ""
            self._load_subscriptions_ui()

    def _start_ping(self):
        sub = next((s for s in self.sub_mgr.subscriptions if s["id"] == self.selected_sub_id), None)
        if not sub or not sub.get("servers"):
            return
        if self.ping_worker and self.ping_worker.isRunning():
            self.ping_worker.stop()
            self.ping_worker.wait()

        self.btn_ping.setEnabled(False)
        self.btn_ping.setText("⚡ Пинг...")

        self.ping_worker = PingWorker(sub["servers"], self)
        self.ping_worker.ping_updated.connect(self._on_single_ping_updated)
        self.ping_worker.all_done.connect(self._on_ping_finished)
        self.ping_worker.start()

    def _on_single_ping_updated(self, srv_id, ms):
        for row in range(self.server_table.rowCount()):
            item = self.server_table.item(row, 0)
            if item and item.data(Qt.UserRole) == srv_id:
                ping_item = self.server_table.item(row, 3)
                if ping_item:
                    if ms is not None:
                        ping_item.setText(f"⚡ {ms} ms")
                        if ms < 100:
                            ping_item.setForeground(Qt.darkGreen)
                        elif ms < 250:
                            ping_item.setForeground(Qt.darkYellow)
                        else:
                            ping_item.setForeground(Qt.red)
                    else:
                        ping_item.setText("Таймаут")
                        ping_item.setForeground(Qt.gray)
                break

    def _on_ping_finished(self):
        self.btn_ping.setEnabled(True)
        self.btn_ping.setText("⚡ Проверить пинг")
        self.sub_mgr.save()

    # --- Manual Tab Logic ---
    def _on_manual_type_changed(self):
        is_vless = self.type_combo.currentText() == "VLESS"
        self.vless_container.setVisible(is_vless)
        self.proxy_container.setVisible(not is_vless)

    def _paste_vless_clipboard(self):
        text = QApplication.clipboard().text().strip()
        if text:
            self.vless_input.setPlainText(text)

    def _on_vless_changed(self):
        text = self.vless_input.toPlainText().strip()
        if not text:
            self.vless_info_label.setText("<i>Вставьте ссылку vless:// выше</i>")
            self.vless_info_label.setStyleSheet("padding: 6px; border-radius: 4px; background-color: #f8f9fa; color: #6c757d;")
            return
        try:
            p = parse_vless_uri(text)
            network = p["params"].get("type") or p["params"].get("network") or "tcp"
            security = p["params"].get("security") or "none"
            tag = p.get("tag") or "Unnamed"
            sni = p["params"].get("sni") or p["params"].get("serverName") or p["host"]
            self.vless_info_label.setText(
                f"<b>✓ Валидный ключ VLESS</b><br>"
                f"<b>Сервер:</b> {p['host']}:{p['port']}<br>"
                f"<b>Транспорт / Безопасность:</b> {network.upper()} + {security.upper()}<br>"
                f"<b>SNI:</b> {sni} | <b>Имя:</b> {tag}"
            )
            self.vless_info_label.setStyleSheet("padding: 6px; border-radius: 4px; background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb;")
        except Exception as e:
            self.vless_info_label.setText(f"<b>✗ Неверный формат VLESS:</b><br>{e}")
            self.vless_info_label.setStyleSheet("padding: 6px; border-radius: 4px; background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb;")

    def _on_host_changed(self, text):
        text = text.strip()
        if text.startswith("vless://"):
            idx = self.type_combo.findText("VLESS")
            if idx >= 0:
                self.type_combo.setCurrentIndex(idx)
                self.vless_input.setPlainText(text)
                self.host_input.blockSignals(True)
                self.host_input.clear()
                self.host_input.blockSignals(False)
            return

        if "@" in text:
            if "://" in text:
                scheme, text = text.split("://", 1)
                scheme_upper = scheme.upper()
                if "SOCKS" in scheme_upper:
                    idx = self.type_combo.findText("SOCKS5")
                    if idx >= 0:
                        self.type_combo.setCurrentIndex(idx)
                elif "HTTP" in scheme_upper:
                    idx = self.type_combo.findText("HTTP")
                    if idx >= 0:
                        self.type_combo.setCurrentIndex(idx)
            auth_part, host_part = text.split("@", 1)
            if ":" in auth_part:
                u, p = auth_part.split(":", 1)
                self.user_input.setText(u)
                self.password_input.setText(p)
            else:
                self.user_input.setText(auth_part)
            if ":" in host_part:
                h, port = host_part.split(":", 1)
                self.host_input.blockSignals(True)
                self.host_input.setText(h)
                self.host_input.blockSignals(False)
                self.port_input.setText(port.split("/")[0])
            else:
                self.host_input.blockSignals(True)
                self.host_input.setText(host_part)
                self.host_input.blockSignals(False)
        elif text.count(":") == 3:
            parts = text.split(":")
            if parts[1].isdigit():
                self.host_input.blockSignals(True)
                self.host_input.setText(parts[0])
                self.host_input.blockSignals(False)
                self.port_input.setText(parts[1])
                self.user_input.setText(parts[2])
                self.password_input.setText(parts[3])
        elif text.count(":") == 1 and not text.startswith("http"):
            parts = text.split(":")
            if parts[1].isdigit():
                self.host_input.blockSignals(True)
                self.host_input.setText(parts[0])
                self.host_input.blockSignals(False)
                self.port_input.setText(parts[1])

    def _on_save_manual_clicked(self):
        if self.type_combo.currentText() == "VLESS":
            text = self.vless_input.toPlainText().strip()
            if not text:
                QMessageBox.warning(self, "Ошибка", "Пожалуйста, введите ключ VLESS.")
                return
            try:
                parse_vless_uri(text)
            except Exception as e:
                QMessageBox.warning(self, "Ошибка", f"Неверный формат VLESS:\n\n{e}")
                return
        self.result_mode = "manual"
        self.accept()

    def get_config(self):
        if self.result_mode == "subscription" and self.selected_server:
            return {
                "enabled": True,
                "mode": "subscription",
                "active_sub_id": self.selected_sub_id,
                "active_server_id": self.selected_server["id"],
                "active_server_name": self.selected_server["name"],
                "type": self.selected_server.get("type", "VLESS")
            }
        else:
            return {
                "enabled": True,
                "mode": "manual",
                "type": self.type_combo.currentText(),
                "host": self.host_input.text().strip(),
                "port": self.port_input.text().strip(),
                "user": self.user_input.text().strip(),
                "password": self.password_input.text(),
                "vless_key": self.vless_input.toPlainText().strip()
            }

class Axela(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Axela Browser with VPN")
        self.resize(1024, 768)

        self.config_path = os.path.join(os.getcwd(), "axela_data", "user_prefs.json")
        self.vpn_config = self.load_vpn_config()
        self.zapret_config_path = os.path.join(os.getcwd(), "axela_data", "zapret_prefs.json")
        self.dpi_server = None
        self.zapret_config = self.load_zapret_config()
        self._auth_dialog_active = False
        self.opacity_config_path = os.path.join(os.getcwd(), "axela_data", "ui_prefs.json")
        self.window_opacity = self.load_window_opacity()

        # 1. Persistent Profile
        storage_path = os.path.join(os.getcwd(), "axela_data")
        self.profile = QWebEngineProfile("AxelaProfile", self)
        self.profile.setPersistentStoragePath(storage_path)
        self.profile.setPersistentCookiesPolicy(QWebEngineProfile.AllowPersistentCookies)
        pl_script = QWebEngineScript()
        pl_script.setName("axela-pointer-lock")
        pl_script.setSourceCode(POINTER_LOCK_SCRIPT)
        pl_script.setInjectionPoint(QWebEngineScript.DocumentCreation)
        pl_script.setWorldId(QWebEngineScript.MainWorld)
        pl_script.setRunsOnSubFrames(True)
        self.profile.scripts().insert(pl_script)
        
        # Enable features
        settings = self.profile.settings()
        settings.setAttribute(QWebEngineSettings.JavascriptEnabled, True)
        settings.setAttribute(QWebEngineSettings.LocalStorageEnabled, True)
        settings.setAttribute(QWebEngineSettings.FullScreenSupportEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebGLEnabled, True)
        settings.setAttribute(QWebEngineSettings.Accelerated2dCanvasEnabled, True)
        settings.setAttribute(QWebEngineSettings.AllowWindowActivationFromJavaScript, True)
        settings.setAttribute(QWebEngineSettings.FocusOnNavigationEnabled, True)
        # GeForce NOW establishes its game stream through WebRTC.  Do not
        # restrict candidates to public interfaces: the active VPN/proxy may
        # expose only a private/local route, which otherwise causes the
        # session handshake to fail with 0xC0F2220F.
        if hasattr(QWebEngineSettings.WebAttribute, "WebRTCPublicInterfacesOnly"):
            settings.setAttribute(QWebEngineSettings.WebRTCPublicInterfacesOnly, False)
        if hasattr(QWebEngineSettings.WebAttribute, "PlaybackRequiresUserGesture"):
            settings.setAttribute(QWebEngineSettings.PlaybackRequiresUserGesture, False)
        
        # Set User-Agent.
        # IMPORTANT: the Chrome version here MUST match the Chromium engine that
        # actually ships inside this PySide6/QtWebEngine build (see Sec-CH-UA
        # header, which the engine generates on its own and CANNOT be spoofed
        # here). A mismatch between User-Agent ("Chrome/129...") and the
        # auto-generated Sec-CH-UA ("Chromium";v="140") is a strong, well known
        # bot-detection signal and is a major reason CAPTCHAs kept appearing
        # even with the VPN off. Instead of a hardcoded version, reuse the
        # engine's own default UA (real Chromium build number) and just replace
        # the "QtWebEngine/x.y.z " marker so it looks like stock Chrome while
        # staying version-consistent with Sec-CH-UA on every Qt update.
        default_ua = self.profile.httpUserAgent() or QWebEngineProfile.defaultProfile().httpUserAgent()
        clean_ua = re.sub(r"QtWebEngine/\S+\s+", "", default_ua)
        self.profile.setHttpUserAgent(clean_ua)

        # Apply initial VPN proxy configuration
        self.apply_proxy_settings()

        # 2. Tabs
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setDocumentMode(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.update_url_bar_on_tab_change)
        self.tabs.currentChanged.connect(lambda _i: self.unlock_cursor())

        # 3. Browser toolbar
        self.btn_back = QPushButton("‹")
        self.btn_back.setToolTip("Назад (Alt+Left)")
        self.btn_back.setFixedWidth(34)
        self.btn_back.clicked.connect(self.go_back)

        self.btn_forward = QPushButton("›")
        self.btn_forward.setToolTip("Вперёд (Alt+Right)")
        self.btn_forward.setFixedWidth(34)
        self.btn_forward.clicked.connect(self.go_forward)

        self.btn_reload = QPushButton("↻")
        self.btn_reload.setToolTip("Обновить (Ctrl+R)")
        self.btn_reload.setFixedWidth(34)
        self.btn_reload.clicked.connect(self.reload_page)

        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText("Введите адрес или поисковый запрос")
        self.url_bar.setClearButtonEnabled(True)
        self.url_bar.returnPressed.connect(self.navigate_to_address)

        self.loading_label = QLabel()
        self.loading_label.setFixedWidth(22)
        self.loading_label.setAlignment(Qt.AlignCenter)
        self.loading_label.setToolTip("Состояние загрузки страницы")

        self.btn_new_tab = QPushButton("+")
        self.btn_new_tab.setToolTip("Новая вкладка (Ctrl+T)")
        self.btn_new_tab.setFixedWidth(34)
        self.btn_new_tab.clicked.connect(self.open_new_tab)

        self.vpn_btn = QPushButton()
        self.vpn_btn.setContextMenuPolicy(Qt.CustomContextMenu)
        self.vpn_btn.customContextMenuRequested.connect(self._on_vpn_btn_context_menu)
        self.update_vpn_button_style()
        self.vpn_btn.clicked.connect(self.toggle_vpn)

        # Zapret is a separate system-level DPI bypass. It never changes the
        # browser's VPN/proxy configuration and is controlled independently.
        self.zapret_btn = QPushButton()
        self.zapret_btn.setContextMenuPolicy(Qt.CustomContextMenu)
        self.zapret_btn.customContextMenuRequested.connect(self._on_zapret_btn_context_menu)
        self.zapret_btn.clicked.connect(self.toggle_zapret)
        self.update_zapret_button_style()
        # Watch the external winws2 process so the button stays in sync
        self._zapret_poll = QTimer(self)
        self._zapret_poll.setInterval(3000)
        self._zapret_poll.timeout.connect(self.refresh_zapret_state)
        self._zapret_poll.start()

        self.opacity_label = QLabel("Прозрачность")
        self.opacity_label.setToolTip("Прозрачность всего окна браузера")
        self.opacity_slider = QSlider(Qt.Horizontal)
        self.opacity_slider.setRange(35, 100)
        self.opacity_slider.setValue(self.window_opacity)
        self.opacity_slider.setFixedWidth(105)
        self.opacity_slider.setToolTip("Прозрачность окна: 35–100%")
        self.opacity_slider.valueChanged.connect(self.set_window_opacity)
        self.opacity_value = QLabel()
        self.opacity_value.setFixedWidth(42)
        self.opacity_value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        # Main layout setup
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(4)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(3)
        toolbar.addWidget(self.btn_back)
        toolbar.addWidget(self.btn_forward)
        toolbar.addWidget(self.btn_reload)
        toolbar.addWidget(self.loading_label)
        toolbar.addWidget(self.url_bar, 1)
        toolbar.addWidget(self.opacity_label)
        toolbar.addWidget(self.opacity_slider)
        toolbar.addWidget(self.opacity_value)
        toolbar.addWidget(self.vpn_btn)
        toolbar.addWidget(self.zapret_btn)
        toolbar.addWidget(self.btn_new_tab)

        layout.addLayout(toolbar)
        layout.addWidget(self.tabs)
        self.setCentralWidget(container)

        # Common browser shortcuts
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.focus_address_bar)
        QShortcut(QKeySequence("Ctrl+T"), self, activated=self.open_new_tab)
        QShortcut(QKeySequence("Ctrl+W"), self, activated=self.close_current_tab)
        QShortcut(QKeySequence("Ctrl+R"), self, activated=self.reload_page)
        QShortcut(QKeySequence("F5"), self, activated=self.reload_page)
        # F11 and Escape provide a reliable way out of GeForce NOW fullscreen.
        QShortcut(QKeySequence("F11"), self, activated=self.toggle_fullscreen)
        QShortcut(QKeySequence("Escape"), self, activated=self.exit_fullscreen)
        QShortcut(QKeySequence("Alt+Left"), self, activated=self.go_back)
        QShortcut(QKeySequence("Alt+Right"), self, activated=self.go_forward)
        QShortcut(QKeySequence("Ctrl+Tab"), self, activated=self.next_tab)
        QShortcut(QKeySequence("Ctrl+Shift+Tab"), self, activated=self.previous_tab)
        QShortcut(QKeySequence("Ctrl+0"), self, activated=self.zoom_reset)
        QShortcut(QKeySequence("Ctrl+="), self, activated=self.zoom_in)
        QShortcut(QKeySequence("Ctrl+Plus"), self, activated=self.zoom_in)
        QShortcut(QKeySequence("Ctrl+-"), self, activated=self.zoom_out)
        QShortcut(QKeySequence("Ctrl+Shift+["), self, activated=self.decrease_opacity)
        QShortcut(QKeySequence("Ctrl+Shift+]"), self, activated=self.increase_opacity)
        QShortcut(QKeySequence("Ctrl+Shift+0"), self, activated=self.reset_opacity)

        self.set_window_opacity(self.window_opacity)
        self.add_new_tab(QUrl("https://www.google.com"), "Google")
        self.update_navigation_controls()

        # Apply stealth immediately
        self.apply_stealth()

    def load_window_opacity(self):
        """Load UI opacity without mixing it into the VPN configuration."""
        default_opacity = 100
        try:
            if os.path.exists(self.opacity_config_path):
                with open(self.opacity_config_path, "r", encoding="utf-8") as f:
                    value = int(json.load(f).get("window_opacity", default_opacity))
                    return max(35, min(100, value))
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as e:
            print(f"Error loading UI preferences: {e}")
        return default_opacity

    def save_window_opacity(self):
        try:
            os.makedirs(os.path.dirname(self.opacity_config_path), exist_ok=True)
            with open(self.opacity_config_path, "w", encoding="utf-8") as f:
                json.dump({"window_opacity": self.window_opacity}, f, indent=2)
        except OSError as e:
            print(f"Error saving UI preferences: {e}")

    def set_window_opacity(self, value):
        """Set opacity for the complete browser window, including web content."""
        try:
            value = max(35, min(100, int(value)))
        except (TypeError, ValueError):
            value = 100
        self.window_opacity = value
        self.setWindowOpacity(value / 100.0)
        if hasattr(self, "opacity_slider") and self.opacity_slider.value() != value:
            self.opacity_slider.blockSignals(True)
            self.opacity_slider.setValue(value)
            self.opacity_slider.blockSignals(False)
        if hasattr(self, "opacity_value"):
            self.opacity_value.setText(f"{value}%")
        if hasattr(self, "opacity_slider"):
            self.opacity_slider.setToolTip(f"Прозрачность окна: {value}%")
        self.save_window_opacity()

    def increase_opacity(self):
        self.set_window_opacity(self.window_opacity + 5)

    def decrease_opacity(self):
        self.set_window_opacity(self.window_opacity - 5)

    def reset_opacity(self):
        self.set_window_opacity(100)

    def load_zapret_config(self):
        """Load Zapret settings (pure-python built-in DPI bypass, no external exe required)."""
        default_config = {
            "enabled": False,
            "port": 10825,
            "bypass_all": True,
            "exceptions_file": os.path.join(os.getcwd(), "axela_data", "exclude.txt")
        }
        try:
            if os.path.exists(self.zapret_config_path):
                with open(self.zapret_config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    default_config.update(data)
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as e:
            print(f"Error loading Zapret config: {e}")
        return default_config

    def save_zapret_config(self):
        try:
            os.makedirs(os.path.dirname(self.zapret_config_path), exist_ok=True)
            with open(self.zapret_config_path, "w", encoding="utf-8") as f:
                json.dump(self.zapret_config, f, indent=4)
        except OSError as e:
            print(f"Error saving Zapret config: {e}")

    def zapret_is_running(self):
        """Return whether the Zapret DPI bypass is active (builtin proxy, browser-only)."""
        if hasattr(self, "dpi_server") and self.dpi_server and self.dpi_server.is_running():
            return True
        return bool(self.zapret_config.get("enabled", False))

    def refresh_zapret_state(self):
        """Sync button/state with the actual builtin proxy state."""
        self.update_zapret_button_style()

    def update_zapret_button_style(self):
        enabled = self.zapret_is_running()
        self.zapret_config["enabled"] = enabled
        self.save_zapret_config()
        if enabled:
            self.zapret_btn.setText("Zapret: ON")
            self.zapret_btn.setStyleSheet("background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; border-radius: 4px; padding: 4px 8px; font-weight: bold;")
            self.zapret_btn.setToolTip("Встроенный Zapret (DPI Bypass) активен — работает только в этом браузере. Нажмите для выключения.")
        else:
            self.zapret_btn.setText("Zapret: OFF")
            self.zapret_btn.setStyleSheet("background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; border-radius: 4px; padding: 4px 8px;")
            self.zapret_btn.setToolTip("Zapret выключен. Нажмите для включения.")

    def toggle_zapret(self):
        # Zapret без UAC: встроенный python DPI-прокси, действует только
        # на трафик этого браузера (системный трафик не трогаем).
        new_state = not self.zapret_config.get("enabled", False)
        self.zapret_config["enabled"] = new_state
        self.save_zapret_config()
        ok, message = self.apply_proxy_settings()
        if not ok:
            self.zapret_config["enabled"] = False
            self.save_zapret_config()
            QMessageBox.warning(self, "Zapret", message)
        self.update_zapret_button_style()

    def open_zapret_exceptions_dialog(self):
        dialog = ZapretExceptionsDialog(
            self.dpi_server,
            self.zapret_config.get("exceptions_file", os.path.join(os.getcwd(), "axela_data", "exclude.txt")),
            self
        )
        dialog.exec()

    def _on_zapret_btn_context_menu(self, pos):
        menu = QMenu(self)
        if self.zapret_is_running():
            action = menu.addAction("⏹ Отключить Zapret")
        else:
            action = menu.addAction("▶ Включить Zapret")
        action.triggered.connect(self.toggle_zapret)
        menu.addSeparator()
        open_action = menu.addAction("⚙ Разрешённые сайты (исключения)...")
        open_action.triggered.connect(self.open_zapret_exceptions_dialog)
        menu.exec(self.zapret_btn.mapToGlobal(pos))
        menu.exec(self.zapret_btn.mapToGlobal(pos))

    def load_vpn_config(self):
        default_config = {
            "enabled": False, 
            "mode": "subscription",
            "active_sub_id": "",
            "active_server_id": "",
            "active_server_name": "",
            "type": "VLESS", 
            "host": "127.0.0.1", 
            "port": "1080",
            "user": "",
            "password": "",
            "vless_key": ""
        }
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    cfg = data.get("vpn", default_config)
                    for k, v in default_config.items():
                        if k not in cfg:
                            cfg[k] = v
                    return cfg
        except Exception as e:
            print(f"Error loading config: {e}")
        return default_config

    def save_vpn_config(self):
        try:
            os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
            data = {}
            if os.path.exists(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    try:
                        data = json.load(f)
                    except:
                        pass
            data["vpn"] = self.vpn_config
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
        except Exception as e:
            print(f"Error saving config: {e}")

    def apply_proxy_settings(self):
        # The built-in Zapret proxy is intentionally browser-only and needs no
        # administrator rights.  Give it priority when enabled; otherwise the
        # VPN branch below silently replaced it with the VPN proxy.
        if self.zapret_config.get("enabled", False):
            port = int(self.zapret_config.get("port", 10825))
            exc_file = self.zapret_config.get(
                "exceptions_file",
                os.path.join(os.getcwd(), "axela_data", "exclude.txt"),
            )
            if not self.dpi_server or not self.dpi_server.is_running():
                self.dpi_server = DpiBypassServer(
                    port=port,
                    exceptions_file=exc_file,
                    bypass_enabled=True,
                )
                if not self.dpi_server.start():
                    self.zapret_config["enabled"] = False
                    self.save_zapret_config()
                    return False, f"Не удалось запустить встроенный Zapret на порту {port}."
            QNetworkProxy.setApplicationProxy(
                QNetworkProxy(QNetworkProxy.HttpProxy, "127.0.0.1", port)
            )
            print(f"Built-in Zapret browser proxy enabled @ 127.0.0.1:{port}")
            return True, "Встроенный Zapret включён"

        if self.vpn_config.get("enabled", False):
            if hasattr(self, "dpi_server") and self.dpi_server and self.dpi_server.is_running():
                self.dpi_server.stop()
            mode = self.vpn_config.get("mode", "subscription")

            if mode == "subscription":
                srv_id = self.vpn_config.get("active_server_id", "")
                srv_name = self.vpn_config.get("active_server_name", "")
                mgr = SubscriptionManager.get_instance()
                srv, sub = mgr.find_server(srv_id, srv_name)
                if not srv:
                    QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))
                    return False, "Выбранный сервер не найден в подписках. Откройте настройки и выберите сервер."

                # Self-heal configuration if matched by fallback
                if srv.get("id") != srv_id or srv.get("name") != srv_name:
                    self.vpn_config["active_server_id"] = srv["id"]
                    self.vpn_config["active_server_name"] = srv["name"]
                    if sub:
                        self.vpn_config["active_sub_id"] = sub["id"]
                    self.save_vpn_config()

                vless_service = VlessService.get_instance()
                storage_path = os.path.join(os.getcwd(), "axela_data")
                ok, msg, local_socks_port = vless_service.start(srv, data_dir=storage_path)
                if not ok:
                    QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))
                    return False, msg

                proxy = QNetworkProxy(QNetworkProxy.Socks5Proxy, "127.0.0.1", local_socks_port)
                QNetworkProxy.setApplicationProxy(proxy)
                active_title = srv.get("name") or f"{srv.get('host')}:{srv.get('port')}"
                print(f"VPN enabled: {active_title} via local SOCKS5 @ 127.0.0.1:{local_socks_port}")
                return True, f"Подключено: {active_title}"
            else:
                proxy_type_str = self.vpn_config.get("type", "VLESS")
                if proxy_type_str == "VLESS":
                    vless_key = self.vpn_config.get("vless_key", "").strip()
                    if not vless_key:
                        QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))
                        return False, "Ключ VLESS пуст. Пожалуйста, введите валидную ссылку vless://."

                    vless_service = VlessService.get_instance()
                    storage_path = os.path.join(os.getcwd(), "axela_data")
                    ok, msg, local_socks_port = vless_service.start(vless_key, data_dir=storage_path)
                    if not ok:
                        QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))
                        return False, msg

                    proxy = QNetworkProxy(QNetworkProxy.Socks5Proxy, "127.0.0.1", local_socks_port)
                    QNetworkProxy.setApplicationProxy(proxy)
                    print(f"VPN Proxy enabled: VLESS via local SOCKS5 @ 127.0.0.1:{local_socks_port}")
                    return True, msg
                else:
                    VlessService.get_instance().stop()
                    host = self.vpn_config.get("host", "127.0.0.1")
                    try:
                        port = int(self.vpn_config.get("port", "1080"))
                    except ValueError:
                        port = 1080

                    user = self.vpn_config.get("user", "")
                    password = self.vpn_config.get("password", "")

                    q_proxy_type = QNetworkProxy.Socks5Proxy if proxy_type_str == "SOCKS5" else QNetworkProxy.HttpProxy
                    proxy = QNetworkProxy(q_proxy_type, host, port)
                    if user:
                        proxy.setUser(user)
                    if password:
                        proxy.setPassword(password)

                    QNetworkProxy.setApplicationProxy(proxy)
                    auth_info = " with auth" if (user or password) else ""
                    print(f"VPN Proxy enabled: {proxy_type_str} @ {host}:{port}{auth_info}")
                    return True, f"Connected to {proxy_type_str} @ {host}:{port}"
        else:
            VlessService.get_instance().stop()
            if hasattr(self, "dpi_server") and self.dpi_server and self.dpi_server.is_running():
                self.dpi_server.stop()
            QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))
            print("VPN and Zapret disabled (NoProxy)")
            return True, "Proxy disabled"

    def handle_proxy_auth(self, request_url, authenticator, proxy_host):
        user = self.vpn_config.get("user", "")
        password = self.vpn_config.get("password", "")
        if user or password:
            authenticator.setUser(user)
            authenticator.setPassword(password)
            return

        if self._auth_dialog_active:
            return

        self._auth_dialog_active = True
        try:
            dialog = ProxyAuthDialog(proxy_host, self)
            if dialog.exec() == QDialog.Accepted:
                u, p = dialog.get_credentials()
                self.vpn_config["user"] = u
                self.vpn_config["password"] = p
                self.save_vpn_config()
                self.apply_proxy_settings()
                self.update_vpn_button_style()
                authenticator.setUser(u)
                authenticator.setPassword(p)
        finally:
            self._auth_dialog_active = False

    def update_vpn_button_style(self):
        enabled = self.vpn_config.get("enabled", False)
        if enabled:
            mode = self.vpn_config.get("mode", "subscription")
            if mode == "subscription":
                name = self.vpn_config.get("active_server_name") or "Сервер"
                stype = self.vpn_config.get("type", "VPN")
                self.vpn_btn.setText(f"VPN: ON ({name})")
                self.vpn_btn.setStyleSheet("background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; border-radius: 4px; padding: 4px 8px; font-weight: bold;")
                self.vpn_btn.setToolTip(f"Подключено к {name} ({stype})\nНажмите для смены сервера или отключения.")
            else:
                ptype = self.vpn_config.get("type", "VLESS")
                if ptype == "VLESS":
                    try:
                        p = parse_vless_uri(self.vpn_config.get("vless_key", ""))
                        tag = p.get("tag") or f"{p['host']}:{p['port']}"
                    except:
                        tag = "VLESS"
                    self.vpn_btn.setText("VPN: ON (VLESS)")
                    self.vpn_btn.setStyleSheet("background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; border-radius: 4px; padding: 4px 8px; font-weight: bold;")
                    self.vpn_btn.setToolTip(f"Connected to VLESS ({tag})\nClick to configure or turn off.")
                else:
                    host = self.vpn_config.get("host", "127.0.0.1")
                    port = self.vpn_config.get("port", "1080")
                    user = self.vpn_config.get("user", "")
                    password = self.vpn_config.get("password", "")
                    auth_str = " (Auth)" if (user or password) else ""
                    self.vpn_btn.setText(f"VPN: ON ({ptype})")
                    self.vpn_btn.setStyleSheet("background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; border-radius: 4px; padding: 4px 8px; font-weight: bold;")
                    self.vpn_btn.setToolTip(f"Connected to {ptype} proxy at {host}:{port}{auth_str}\nClick to configure or turn off.")
        else:
            self.vpn_btn.setText("VPN: OFF")
            self.vpn_btn.setStyleSheet("background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; border-radius: 4px; padding: 4px 8px;")
            self.vpn_btn.setToolTip("VPN отключен.\nНажмите для выбора сервера или настройки.")

    def toggle_vpn(self):
        enabled = self.vpn_config.get("enabled", False)
        if not enabled:
            # Open settings dialog to choose server / configure
            dialog = VpnSettingsDialog(self, self.vpn_config)
            if dialog.exec() == QDialog.Accepted:
                self.vpn_config = dialog.get_config()
                self.save_vpn_config()
                ok, msg = self.apply_proxy_settings()
                if not ok:
                    self.vpn_config["enabled"] = False
                    self.save_vpn_config()
                    self.update_vpn_button_style()
                    QMessageBox.warning(self, "Ошибка подключения", f"Не удалось подключиться:\n\n{msg}")
                    return
                self.update_vpn_button_style()
                srv_name = self.vpn_config.get("active_server_name") or self.vpn_config.get("type", "VPN")
                QMessageBox.information(self, "VPN Включен", f"Успешное подключение к «{srv_name}».")
        else:
            # Give options: Turn Off or Change Server
            msg = QMessageBox(self)
            msg.setWindowTitle("Управление VPN")
            current = self.vpn_config.get("active_server_name") or self.vpn_config.get("type", "VPN")
            msg.setText(f"VPN сейчас активен: <b>{current}</b>")
            msg.setInformativeText("Выберите действие:")
            btn_off = msg.addButton("Отключить VPN", QMessageBox.DestructiveRole)
            btn_settings = msg.addButton("Выбрать другой сервер / Настройки", QMessageBox.ActionRole)
            btn_cancel = msg.addButton("Отмена", QMessageBox.RejectRole)
            msg.exec()

            if msg.clickedButton() == btn_off:
                self.vpn_config["enabled"] = False
                self.save_vpn_config()
                self.apply_proxy_settings()
                self.update_vpn_button_style()
                QMessageBox.information(self, "VPN Отключен", "VPN успешно отключен.")
            elif msg.clickedButton() == btn_settings:
                dialog = VpnSettingsDialog(self, self.vpn_config)
                if dialog.exec() == QDialog.Accepted:
                    self.vpn_config = dialog.get_config()
                    self.save_vpn_config()
                    ok, res_msg = self.apply_proxy_settings()
                    if not ok:
                        self.vpn_config["enabled"] = False
                        self.save_vpn_config()
                        self.update_vpn_button_style()
                        QMessageBox.warning(self, "Ошибка подключения", f"Не удалось подключиться:\n\n{res_msg}")
                        return
                    self.update_vpn_button_style()
                    srv_name = self.vpn_config.get("active_server_name") or self.vpn_config.get("type", "VPN")
                    QMessageBox.information(self, "VPN Обновлен", f"Переключено на «{srv_name}».")

    def _on_vpn_btn_context_menu(self, pos):
        menu = QMenu(self)

        # 1. Quick toggle
        if self.vpn_config.get("enabled", False):
            off_action = menu.addAction("⏹ Отключить VPN")
            off_action.triggered.connect(self._quick_disconnect_vpn)
        else:
            on_action = menu.addAction("▶ Включить VPN")
            on_action.triggered.connect(self._quick_connect_vpn)

        menu.addSeparator()

        # 2. Quick list of servers from active subscription
        mgr = SubscriptionManager.get_instance()
        active_sub_id = self.vpn_config.get("active_sub_id")
        sub = next((s for s in mgr.subscriptions if s["id"] == active_sub_id), None)
        if not sub and mgr.subscriptions:
            sub = mgr.subscriptions[0]

        if sub and sub.get("servers"):
            sub_menu = menu.addMenu(f"⚡ Серверы: {sub['name']}")
            current_srv_id = self.vpn_config.get("active_server_id")
            for srv in sub["servers"][:25]:
                is_active = (srv["id"] == current_srv_id and self.vpn_config.get("enabled", False))
                prefix = "✓ " if is_active else "   "
                act = sub_menu.addAction(f"{prefix}{srv['name']} ({srv.get('type', 'VLESS')})")
                act.triggered.connect(lambda checked=False, s=srv, sid=sub["id"]: self._switch_to_server(sid, s))

        menu.addSeparator()
        settings_action = menu.addAction("⚙ Настройки прокси и подписок...")
        settings_action.triggered.connect(self.toggle_vpn)

        menu.exec(self.vpn_btn.mapToGlobal(pos))

    def _quick_disconnect_vpn(self):
        self.vpn_config["enabled"] = False
        self.save_vpn_config()
        self.apply_proxy_settings()
        self.update_vpn_button_style()

    def _quick_connect_vpn(self):
        self.vpn_config["enabled"] = True
        self.save_vpn_config()
        ok, msg = self.apply_proxy_settings()
        if not ok:
            self.vpn_config["enabled"] = False
            self.save_vpn_config()
            self.update_vpn_button_style()
            QMessageBox.warning(self, "Ошибка подключения", msg)
            return
        self.update_vpn_button_style()

    def _switch_to_server(self, sub_id, server):
        self.vpn_config["enabled"] = True
        self.vpn_config["mode"] = "subscription"
        self.vpn_config["active_sub_id"] = sub_id
        self.vpn_config["active_server_id"] = server["id"]
        self.vpn_config["active_server_name"] = server["name"]
        self.vpn_config["type"] = server.get("type", "VLESS")
        self.save_vpn_config()
        ok, msg = self.apply_proxy_settings()
        if not ok:
            self.vpn_config["enabled"] = False
            self.save_vpn_config()
            self.update_vpn_button_style()
            QMessageBox.warning(self, "Ошибка подключения", msg)
            return
        self.update_vpn_button_style()

    def add_new_tab(self, qurl=None, label="Новая вкладка", activate=True):
        browser = QWebEngineView()
        page = BrowserPage(self.profile, browser, self)
        page.proxyAuthenticationRequired.connect(self.handle_proxy_auth)
        browser.setPage(page)

        browser.urlChanged.connect(lambda q, b=browser: self.update_url_bar(b, q))
        browser.titleChanged.connect(lambda t, b=browser: self.update_tab_title(b, t))
        browser.loadStarted.connect(lambda b=browser: self.on_page_load_started(b))
        browser.loadProgress.connect(lambda value, b=browser: self.on_page_load_progress(b, value))
        browser.loadFinished.connect(lambda ok, b=browser: self.on_page_load_finished(b, ok))

        if qurl:
            browser.setUrl(qurl)

        index = self.tabs.addTab(browser, label)
        if activate:
            self.tabs.setCurrentIndex(index)
        self.update_navigation_controls()
        return browser

    def open_new_tab(self):
        self.add_new_tab(QUrl("https://www.google.com"), "Новая вкладка")

    def open_webengine_tab(self, window_type):
        activate = window_type != QWebEnginePage.WebBrowserBackgroundTab
        browser = self.add_new_tab(label="Новая вкладка", activate=activate)
        return browser.page()

    def current_browser(self):
        browser = self.tabs.currentWidget()
        return browser if isinstance(browser, QWebEngineView) else None

    def navigate_to_address(self):
        text = self.url_bar.text().strip()
        if not text:
            return

        # Accept ordinary host names and search everything else.
        if "://" not in text:
            if re.match(r"^(localhost|[\w-]+\.[\w.-]+)(:\d+)?([/?#].*)?$", text, re.IGNORECASE):
                text = "https://" + text
            else:
                text = "https://www.google.com/search?q=" + QUrl.toPercentEncoding(text).data().decode("ascii")

        browser = self.current_browser()
        if browser:
            browser.setUrl(QUrl.fromUserInput(text))

    def focus_address_bar(self):
        self.url_bar.setReadOnly(False)
        self.url_bar.setFocus()
        self.url_bar.selectAll()

    def go_back(self):
        browser = self.current_browser()
        if browser and browser.history().canGoBack():
            browser.back()

    def go_forward(self):
        browser = self.current_browser()
        if browser and browser.history().canGoForward():
            browser.forward()

    def reload_page(self):
        browser = self.current_browser()
        if browser:
            browser.reload()

    def zoom_in(self):
        browser = self.current_browser()
        if browser:
            browser.setZoomFactor(min(browser.zoomFactor() + 0.1, 5.0))
            self.show_zoom_popup()

    def zoom_out(self):
        browser = self.current_browser()
        if browser:
            browser.setZoomFactor(max(browser.zoomFactor() - 0.1, 0.3))
            self.show_zoom_popup()

    def zoom_reset(self):
        browser = self.current_browser()
        if browser:
            browser.setZoomFactor(1.0)
            self.show_zoom_popup()

    def show_zoom_popup(self):
        """Small Chrome-like bubble showing current zoom percent with +/- controls."""
        browser = self.current_browser()
        if not browser:
            return

        popup = getattr(self, "_zoom_popup", None)
        if popup is None:
            popup = QWidget(self, Qt.Popup | Qt.FramelessWindowHint)
            popup.setAttribute(Qt.WA_StyledBackground, True)
            popup.setStyleSheet("background-color: #2d2d30; border: 1px solid #555; border-radius: 6px;")
            layout = QHBoxLayout(popup)
            layout.setContentsMargins(10, 6, 10, 6)
            layout.setSpacing(6)
            minus_btn = QPushButton("−")
            minus_btn.setFixedSize(30, 30)
            label = QLabel("100%")
            label.setStyleSheet("font-weight: bold; font-size: 14px;")
            label.setFixedWidth(56)
            label.setAlignment(Qt.AlignCenter)
            plus_btn = QPushButton("+")
            plus_btn.setFixedSize(30, 30)
            reset_btn = QPushButton("Сброс")
            reset_btn.setFixedHeight(30)
            for b in (minus_btn, plus_btn, reset_btn):
                b.setStyleSheet("padding: 2px;")
            minus_btn.clicked.connect(lambda: (self.zoom_out(), popup.raise_()))
            plus_btn.clicked.connect(lambda: (self.zoom_in(), popup.raise_()))
            reset_btn.clicked.connect(lambda: (self.zoom_reset(), popup.raise_()))
            layout.addWidget(minus_btn)
            layout.addWidget(label)
            layout.addWidget(plus_btn)
            layout.addWidget(reset_btn)
            self._zoom_popup = popup
            self._zoom_label = label

        self._zoom_label.setText(f"{int(round(browser.zoomFactor() * 100))}%")
        # anchor near the top-right corner of the toolbar (like Chrome's zoom bubble)
        anchor = self.btn_new_tab.mapToGlobal(self.btn_new_tab.rect().center())
        popup.adjustSize()
        popup.move(anchor.x() - popup.width() + 10, anchor.y() + 14)
        popup.show()
        popup.raise_()
        # auto-hide after 2.5 s of inactivity
        timer = getattr(self, "_zoom_popup_timer", None)
        if timer is None:
            timer = QTimer(self)
            timer.setSingleShot(True)
            timer.timeout.connect(popup.hide)
            self._zoom_popup_timer = timer
        timer.start(2000)

    def update_navigation_controls(self):
        browser = self.current_browser()
        if not browser:
            self.btn_back.setEnabled(False)
            self.btn_forward.setEnabled(False)
            self.btn_reload.setEnabled(False)
            return
        self.btn_back.setEnabled(browser.history().canGoBack())
        self.btn_forward.setEnabled(browser.history().canGoForward())
        self.btn_reload.setEnabled(True)

    def on_page_load_started(self, browser):
        if browser == self.current_browser():
            self.loading_label.setText("…")
            self.btn_reload.setText("×")
        self.update_navigation_controls()

    def on_page_load_progress(self, browser, value):
        if browser == self.current_browser():
            self.loading_label.setText(f"{value}%" if value < 100 else "")

    def on_page_load_finished(self, browser, ok):
        if browser == self.current_browser():
            self.loading_label.setText("" if ok else "!")
            self.btn_reload.setText("↻")
        self.update_navigation_controls()

    def update_url_bar(self, browser, qurl):
        if browser == self.tabs.currentWidget():
            self.url_bar.setText(qurl.toString())
            self.update_navigation_controls()

    def update_url_bar_on_tab_change(self, index):
        browser = self.tabs.widget(index)
        if browser:
            self.url_bar.setText(browser.url().toString())
        self.update_navigation_controls()

    def update_tab_title(self, browser, title):
        index = self.tabs.indexOf(browser)
        if index < 0:
            return
        clean_title = (title or "Новая вкладка").strip()
        self.tabs.setTabText(index, clean_title[:28])
        self.tabs.setTabToolTip(index, clean_title)

    def next_tab(self):
        if self.tabs.count() > 1:
            self.tabs.setCurrentIndex((self.tabs.currentIndex() + 1) % self.tabs.count())

    def previous_tab(self):
        if self.tabs.count() > 1:
            self.tabs.setCurrentIndex((self.tabs.currentIndex() - 1) % self.tabs.count())

    def close_current_tab(self):
        self.close_tab(self.tabs.currentIndex())

    def close_tab(self, index):
        if self.tabs.count() > 1:
            widget = self.tabs.widget(index)
            self.tabs.removeTab(index)
            if widget:
                widget.deleteLater()
            self.update_navigation_controls()

    def toggle_fullscreen(self):
        """Toggle the app fullscreen state (F11)."""
        if self.isFullScreen():
            self.exit_fullscreen()
        else:
            self._fullscreen_was_maximized = self.isMaximized()
            self.showFullScreen()

    def exit_fullscreen(self):
        """Leave fullscreen while preserving the previous window state."""
        if not self.isFullScreen():
            return
        was_maximized = getattr(self, "_fullscreen_was_maximized", False)
        self.showNormal()
        if was_maximized:
            self.showMaximized()

    def keyPressEvent(self, event):
        # Some WebEngine pages consume Escape before QShortcut receives it.
        if event.key() == Qt.Key_Escape and self.isFullScreen():
            self.exit_fullscreen()
            event.accept()
            return
        super().keyPressEvent(event)

    def apply_stealth(self):
        hwnd = int(self.winId())
        
        # Hide from screen capture
        result = user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
        if not result:
            print(f"Failed to apply stealth. Error: {ctypes.GetLastError()}")
        
        # Hide from taskbar
        try:
            ex_style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            ex_style |= WS_EX_TOOLWINDOW
            ex_style &= ~WS_EX_APPWINDOW
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex_style)
        except Exception as e:
            print(f"Failed to hide from taskbar: {e}")

    def lock_cursor(self, view):
        """Ограничивает курсор областью содержимого страницы (ClipCursor)."""
        try:
            if view is None or not view.isVisible() or not self.isActiveWindow():
                return
            top_left = view.mapToGlobal(view.rect().topLeft())
            bottom_right = view.mapToGlobal(view.rect().bottomRight())
            rect = RECT(top_left.x(), top_left.y(), bottom_right.x() + 1, bottom_right.y() + 1)
            user32.ClipCursor(ctypes.byref(rect))
            self._cursor_clipped = True
            self._cursor_lock_view = view
            # ClipCursor is a process-wide Windows constraint.  Keep it aligned
            # with the browser content after resize/move and tab switches.
            if not hasattr(self, "_cursor_clip_timer"):
                self._cursor_clip_timer = QTimer(self)
                self._cursor_clip_timer.setInterval(100)
                self._cursor_clip_timer.timeout.connect(self._refresh_cursor_clip)
            self._cursor_clip_timer.start()
        except Exception as e:
            print(f"Failed to clip cursor: {e}")

    def _refresh_cursor_clip(self):
        """Refresh the native clip rectangle while pointer lock is active."""
        view = getattr(self, "_cursor_lock_view", None)
        if not self._cursor_clipped or view is None or not self.isActiveWindow() or not view.isVisible():
            self.unlock_cursor()
            return
        top_left = view.mapToGlobal(view.rect().topLeft())
        bottom_right = view.mapToGlobal(view.rect().bottomRight())
        rect = RECT(top_left.x(), top_left.y(), bottom_right.x() + 1, bottom_right.y() + 1)
        user32.ClipCursor(ctypes.byref(rect))

    def unlock_cursor(self):
        """Снимает ограничение курсора."""
        try:
            user32.ClipCursor(None)
        except Exception as e:
            print(f"Failed to release cursor clip: {e}")
        timer = getattr(self, "_cursor_clip_timer", None)
        if timer:
            timer.stop()
        self._cursor_clipped = False
        self._cursor_lock_view = None

    def changeEvent(self, event):
        # Снимаем ClipCursor при сворачивании или потере фокуса окна
        if event.type() == event.Type.WindowStateChange and self.isMinimized():
            self.unlock_cursor()
        elif event.type() == event.Type.ActivationChange and not self.isActiveWindow():
            self.unlock_cursor()
        super().changeEvent(event)

    def closeEvent(self, event):
        self.unlock_cursor()
        if hasattr(self, "dpi_server") and self.dpi_server and self.dpi_server.is_running():
            self.dpi_server.stop()
        VlessService.get_instance().stop()
        super().closeEvent(event)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    browser = Axela()
    browser.show()
    sys.exit(app.exec())
