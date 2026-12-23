"""UI/Tray interface functions for Sakura Flow."""
import os
import subprocess
import sys
import threading
import time
import ctypes
import logging

from PyQt5.QtWidgets import (QApplication, QSystemTrayIcon, QMenu, QAction, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLineEdit, QTextEdit, QLabel, QMessageBox, QShortcut)
from PyQt5.QtGui import QDesktopServices, QIcon, QCursor, QPixmap, QKeySequence, QPalette, QColor
from PyQt5.QtCore import QUrl, Qt, QTimer, QMetaObject, Q_ARG, pyqtSlot, QObject, QPoint

_APP_ID = "Ekcler.SakuraFlow"
_APP_DISPLAY_NAME = "Sakura Flow"

try:
    # AUMID один для процесса и окон (см. _tag_top_windows): раньше процесс
    # регистрировал другой ID и taskbar-группа могла не находить имя.
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(_APP_ID)
except Exception:
    pass

try:
    from .config import ICON_PATH, CHECK_ICON_PATH, LOG_FILE
    from . import service, autostart, state, tools
except ImportError:
    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _root not in sys.path:
        sys.path.insert(0, _root)
    from src.config import ICON_PATH, CHECK_ICON_PATH, LOG_FILE
    from src import service, autostart, state, tools

# Единый иконка приложения: раньше setWindowIcon(QIcon(ICON_PATH)) создавал
# НОВЫЙ QIcon (и декодировал .ico заново) в 5 местах (окно, трей, диалоги).
_APP_ICON = None


def _app_icon():
    global _APP_ICON
    if _APP_ICON is None:
        try:
            _APP_ICON = QIcon(str(ICON_PATH)) if ICON_PATH.exists() else QIcon()
        except Exception:
            _APP_ICON = QIcon()
    return _APP_ICON

# Иконки меню Старт/Стоп фиксированного размера 16x16. QMenu резервирует колонку
# иконок, ТОЛЬКО если хотя бы у одного пункта есть иконка — при выкл (QIcon())
# колонка схлопывалась и весь текст меню «прыгал» влево (сносило табуляцию).
_START_PLACEHOLDER = None
_START_CHECK_ICON = None


def _start_menu_icons():
    global _START_PLACEHOLDER, _START_CHECK_ICON
    if _START_PLACEHOLDER is None:
        base = QPixmap(16, 16)
        base.fill(Qt.transparent)
        _START_PLACEHOLDER = QIcon(base)
    if _START_CHECK_ICON is None:
        pm = QPixmap()
        if CHECK_ICON_PATH.exists():
            pm = QPixmap(str(CHECK_ICON_PATH))
        if not pm.isNull():
            _START_CHECK_ICON = QIcon(pm.scaled(
                16, 16, Qt.IgnoreAspectRatio, Qt.SmoothTransformation))
        else:
            _START_CHECK_ICON = _START_PLACEHOLDER
    return _START_PLACEHOLDER, _START_CHECK_ICON


class _GuiBridge(QObject):
    """Мост «рабочий поток → GUI-поток»: @pyqtSlot(object) исполняет callable в
    потоке владельца (GUI). Используется воркерами (Start/Stop) для мгновенного
    вызова _finish вместо ожидания тика 1s sync-таймера — Qt доставляет
    QMetaCallEvent в event loop GUI-потока (QueuedConnection = thread-safe)."""

    @pyqtSlot(object)
    def _run(self, fn):
        try:
            fn()
        except Exception as e:
            logging.error(f"[bridge] {e}")


def _post_to_gui(bridge, fn):
    """Queued-передать callable в GUI-поток. Фоновый воркер может закончиться
    ПОСЛЕ закрытия окна/рестарта трея — C++-объект моста уже удалён, и
    invokeMethod кидает RuntimeError. Такой результат всё равно некому
    применять, поэтому просто молча пропускаем."""
    try:
        QMetaObject.invokeMethod(bridge, "_run", Qt.QueuedConnection,
                                 Q_ARG(object, fn))
    except RuntimeError:
        logging.debug("[bridge] GUI-мост уже удалён — результат воркера пропущен")


def _post_slot(receiver, slot, qarg):
    """То же для вызова слота не-моста (MTProxy/логи): окно могло закрыться,
    пока воркер ещё считал — Qt-объект уже удалён, invokeMethod кидает."""
    try:
        QMetaObject.invokeMethod(receiver, slot, Qt.QueuedConnection, qarg)
    except RuntimeError:
        logging.debug(f"[gui] {slot}: получатель уже удалён — сигнал пропущен")


class ListEditorWindow(QWidget):
    """Редактор листов (blocklist / ignore list).

    Обычное ресайзное окно БЕЗ WindowStaysOnTopHint: подтверждение при
    несохранённых изменениях, счётчики доменов/строк, sort&dedupe,
    валидация строк и Ctrl+S."""

    def __init__(self, restart_func, list_type="general"):
        super().__init__()
        self.restart_func = restart_func
        self.list_type = list_type
        self._original = ""
        self._dirty = False
        self.init_ui()

    def init_ui(self):
        if self.list_type == "general":
            base_title = "Sakura Blocklist Editor"
            self._file_name = "list-general.txt"
        else:
            base_title = "Sakura Ignore List Editor"
            self._file_name = "list-exclude.txt"
        self._base_title = base_title
        self.setWindowTitle(base_title)
        self.setWindowIcon(_app_icon())
        self.setWindowFlags(Qt.Window)
        self.resize(600, 640)
        self.setMinimumSize(480, 520)
        self.setStyleSheet("""
            QWidget { background-color: #0f0a12; color: #ffffff; font-family: 'Segoe UI'; }
            QLabel { color: #c8c8d8; }
            QTextEdit { background-color: #1a141d; border: 1px solid #3d1b28; color: #ffffff; font-family: 'Consolas'; font-size: 12px; selection-background-color: #3d1b28; }
            QPushButton { background-color: #2d1621; border: 1px solid #3d1b28; color: #ffffff; padding: 5px 12px; border-radius: 3px; font-weight: bold; }
            QPushButton:hover { background-color: #3d1b28; }
            QPushButton:disabled { color: #5a5460; background-color: #1a141d; border-color: #241319; }
        """)
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        header = QHBoxLayout()
        file_lbl = QLabel(f"Editing: {self._file_name}")
        file_lbl.setStyleSheet("font-weight: bold; color: #ff79c6; border: none;")
        self.count_lbl = QLabel("0 domains")
        self.count_lbl.setAlignment(Qt.AlignRight)
        header.addWidget(file_lbl)
        header.addStretch(1)
        header.addWidget(self.count_lbl)
        root.addLayout(header)

        bar = QHBoxLayout()
        sort_btn = QPushButton("Sort && Deduplicate")
        reload_btn = QPushButton("Reload")
        bar.addWidget(sort_btn)
        bar.addWidget(reload_btn)
        bar.addStretch(1)
        root.addLayout(bar)

        self.text_edit = QTextEdit()
        self.text_edit.setAcceptRichText(False)
        root.addWidget(self.text_edit, 1)

        self.status_lbl = QLabel("Entries: 0 | Domains: 0")
        root.addWidget(self.status_lbl)

        actions = QHBoxLayout()
        actions.addStretch(1)
        cancel_btn = QPushButton("Cancel")
        save_btn = QPushButton("SAVE AND RESTART SERVICE")
        actions.addWidget(cancel_btn)
        actions.addWidget(save_btn)
        root.addLayout(actions)

        self.text_edit.textChanged.connect(self._on_text_changed)
        sort_btn.clicked.connect(self.sort_dedupe)
        reload_btn.clicked.connect(self.reload)
        save_btn.clicked.connect(self.save_data)
        cancel_btn.clicked.connect(self.close)
        QShortcut(QKeySequence("Ctrl+S"), self, self.save_data)

        # Пересчёт статистики по всему тексту (splitlines + 2 setText) на КАЖДОЙ
        # клавише — заметный лаг на большом блоклисте. Откладываем его на 120 мс
        # после последней правки; флаг *_dirty/заголовок обновляем сразу.
        self._stats_timer = QTimer(self)
        self._stats_timer.setSingleShot(True)
        self._stats_timer.setInterval(120)
        self._stats_timer.timeout.connect(self._update_stats)

        self._load()

    def _load(self):
        if self.list_type == "general":
            self._original = tools.read_blocklist()
        else:
            self._original = tools.read_ignore_list()
        self.text_edit.setPlainText(self._original)
        self._dirty = False
        self._stats_timer.stop()
        self._update_stats()
        self._update_title()

    def _on_text_changed(self):
        # Один toPlainText() вместо трёх (раньше ещё 2 внутри _update_stats).
        self._dirty = self.text_edit.toPlainText() != self._original
        self._update_title()
        self._stats_timer.start()  # тяжёлый подсчёт — после паузы в наборе

    def _update_stats(self):
        entries = 0
        domains = 0
        for line in self.text_edit.toPlainText().splitlines():
            s = line.strip()
            if not s:
                continue
            entries += 1
            if not s.startswith("#"):
                domains += 1
        self.status_lbl.setText(f"Entries: {entries} | Domains: {domains}")
        self.count_lbl.setText(f"{domains} domains")

    def _update_title(self):
        title = self._base_title + (" *" if self._dirty else "")
        if self.windowTitle() != title:
            self.setWindowTitle(title)

    def sort_dedupe(self):
        seen = set()
        out = []
        for line in self.text_edit.toPlainText().splitlines():
            s = line.strip()
            if not s or s in seen:
                continue
            seen.add(s)
            out.append(s)
        out.sort()
        self.text_edit.setPlainText("\n".join(out))

    def reload(self):
        if self._dirty:
            r = QMessageBox.question(self, "Reload", "Discard unsaved changes and reload from disk?",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if r != QMessageBox.Yes:
                return
        self._load()

    @staticmethod
    def _validate_lines(text):
        bad = []
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if (" " in s or "\t" in s or "://" in s or "/" in s
                    or s.startswith(".") or s.endswith(".")):
                bad.append(s)
        return sorted(set(bad))

    def save_data(self):
        text = self.text_edit.toPlainText()

        bad = self._validate_lines(text)
        if bad:
            shown = "\n".join(bad[:8]) + ("\n..." if len(bad) > 8 else "")
            r = QMessageBox.warning(self, "Invalid lines",
                                    f"These lines don't look like domains:\n\n{shown}\n\nSave anyway?",
                                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if r != QMessageBox.Yes:
                return

        domains = [l.strip() for l in text.splitlines()
                   if l.strip() and not l.strip().startswith("#")]
        if not domains:
            r = QMessageBox.question(self, "Empty list",
                                     "The list will be empty. Are you sure?",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if r != QMessageBox.Yes:
                return

        if self.list_type == "general":
            ok = tools.save_blocklist(text)
        else:
            ok = tools.save_ignore_list(text)
        if not ok:
            QMessageBox.critical(self, "Error", "Failed to write the list file.")
            return

        self._dirty = False
        self._update_title()

        def _restart_task():
            try:
                # stop_service теперь сама удаляет службу и ждёт полного стопа
                service.stop_service()
                if self.restart_func:
                    self.restart_func()
            except Exception as e:
                logging.error(f"[list] restart after save: {e}")

        if self.restart_func:
            threading.Thread(target=_restart_task, daemon=True).start()
        else:
            service.stop_service()
        self.close()

    def closeEvent(self, event):
        if not self._dirty:
            super().closeEvent(event)
            return
        r = QMessageBox.question(self, "Unsaved changes",
                                 "Save changes before closing?",
                                 QMessageBox.Save | QMessageBox.Discard | QMessageBox.Cancel,
                                 QMessageBox.Save)
        if r == QMessageBox.Save:
            event.ignore()
            self.save_data()
        elif r == QMessageBox.Discard:
            self._dirty = False
            super().closeEvent(event)
        else:
            event.ignore()

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Escape:
            self.close()
            return
        super().keyPressEvent(event)


class NetworkToolsWindow(QWidget):
    def __init__(self, restart_func):
        super().__init__()
        self.restart_func = restart_func
        self.best_dns_found = None
        self._bridge = _GuiBridge()
        self._dns_busy = False
        self.list_editor = None
        self.ignore_list_editor = None
        self._tg_proxy_on = False
        self._mtproto_running = False
        self._ipv6_reapplied = False
        self._ipv6_sync_warned = False
        _saved = state.load_state()
        # Кнопка отражает намерение пользователя: если он выключал IPv6, показываем
        # «выключен» даже когда Windows сбросила настройку после обновления — иначе
        # авто-возврат в _sync_ipv6_btn не сработает.
        if _saved.get("ipv6_user_disabled"):
            self._ipv6_on = False
        else:
            self._ipv6_on = not tools.is_ipv6_disabled()
        state.save_state(ipv6_enabled=self._ipv6_on)
        self.init_ui()
        
        # Переиспользуем уже прочитанный state: лишняя read+json на старте
        # окна не нужна, как и два разных generate_secret() для placeholder/text.
        app_state = _saved
        self.tg_port_input.setText(str(app_state.get("mtproto_port", 1443)))
        self.tg_host_input.setText(app_state.get("mtproto_host", "127.0.0.1"))
        secret_init = app_state.get("mtproto_secret") or tools.generate_secret()
        self.tg_secret_input.setPlaceholderText(secret_init)
        self.tg_secret_input.setText(secret_init)
        
        if app_state.get("mtproto_enabled", False):
            self._mtproto_running = True
            self.mtproto_toggle_btn.setText("STOP")
            self.mtproto_toggle_btn.setStyleSheet("""
                QPushButton { background-color: rgba(255, 77, 136, 0.25); border: 1px solid #ff4d88; color: #ff7aa2; font-weight: bold; padding: 10px; border-radius: 4px; }
                QPushButton:hover { background-color: rgba(255, 122, 162, 0.35); border: 1px solid #ff7aa2; }
            """)
        
        self.game_filter_btn.setText(self._get_game_filter_label())
        self.ipset_btn.setText(self._get_ipset_label())
        self.youtube_ws_btn.setText(self._get_youtube_ws_label())
        
        self.log_area.append("")
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_stats)
        self.timer.start(1000)

    def log_append(self, text, color=None):
        """Thread-safe log append. color: 'green', 'red' or None. Runs on the worker
        thread; the actual GUI write is queued to this window's slots (thread-safe)
        and the log is trimmed to keep QTextDocument from growing unboundedly."""
        if color:
            html = f'<span style="color: {color};">{text}</span>'
        else:
            html = text
        try:
            QMetaObject.invokeMethod(self.log_area, "append",
                                     Qt.QueuedConnection, Q_ARG(str, html))
            QMetaObject.invokeMethod(self, "_trim_log",
                                     Qt.QueuedConnection)
        except Exception as e:
            logging.error(f"[log] append failed: {e}")

    _MAX_LOG_BLOCKS = 4000

    _MTPROTO_START_STYLE = """
        QPushButton { background-color: rgba(45, 80, 60, 0.5); border: 1px solid rgba(123, 237, 159, 0.4); color: #7bed9f; font-weight: bold; padding: 8px; border-radius: 4px; }
        QPushButton:hover { background-color: rgba(46, 213, 115, 0.25); border: 1px solid #2ed573; }
        QPushButton:disabled { background-color: rgba(120, 120, 120, 0.22); border: 1px solid rgba(170, 170, 170, 0.45); color: rgba(180, 180, 180, 0.7); }
    """
    _MTPROTO_STOP_STYLE = """
        QPushButton { background-color: rgba(255, 77, 136, 0.25); border: 1px solid #ff4d88; color: #ff7aa2; font-weight: bold; padding: 8px; border-radius: 4px; }
        QPushButton:hover { background-color: rgba(255, 122, 162, 0.35); border: 1px solid #ff7aa2; }
        QPushButton:disabled { background-color: rgba(120, 120, 120, 0.22); border: 1px solid rgba(170, 170, 170, 0.45); color: rgba(180, 180, 180, 0.7); }
    """

    @pyqtSlot()
    def _trim_log(self):
        """Не даём логу-документу расти бесконечно: если строк (блоков) стало больше
        лимита, удаляем верхнюю часть. Иначе QTextDocument копит все строки в памяти
        и после многих запусков кнопки процесс «раздувается» (20 -> 36 МБ и выше)."""
        doc = self.log_area.document()
        try:
            excess = doc.blockCount() - self._MAX_LOG_BLOCKS
            if excess <= 0:
                return
            # Раньше удаляли по одному блоку за вызов — при пачке логов это
            # десятки перерисовок QTextDocument. Удаляем все лишние блоки сразу.
            cur = self.log_area.textCursor()
            cur.setPosition(doc.begin().position())
            cur.setPosition(doc.findBlockByNumber(excess).position(),
                            cur.KeepAnchor)
            cur.removeSelectedText()
        except Exception as e:
            logging.error(f"[log] trim: {e}")

    def _run_bg(self, work, done):
        """Выполнить тяжёлую операцию (netsh/reg/файл) в фоне, а результат
        вернуть в GUI-поток через мост. Формат: done(result, error)."""
        def _task():
            result = None
            error = None
            try:
                result = work()
            except Exception as e:
                logging.error(f"[tools] bg task: {e}")
                error = e

            def _apply():
                done(result, error)

            _post_to_gui(self._bridge, _apply)

        threading.Thread(target=_task, daemon=True).start()

    def _schedule_ipv6_sync(self):
        """Проверка/авто-откат IPv6 может дёрнуть reg + netsh на каждом
        интерфейсе — запускаем в фоне, в GUI только флаги и логи."""
        if getattr(self, "_ipv6_sync_busy", False):
            return
        self._ipv6_sync_busy = True

        def _task():
            try:
                self._sync_ipv6_btn()
            except Exception as e:
                logging.error(f"[ipv6] sync: {e}")
            finally:
                def _apply():
                    self._ipv6_sync_busy = False

                _post_to_gui(self._bridge, _apply)

        threading.Thread(target=_task, daemon=True).start()

    def init_ui(self):
        self.setWindowTitle("Sakura Flow")
        self.setFixedSize(450, 800)
        self.setWindowIcon(_app_icon())
        self.setWindowFlags(Qt.Window)
        self.setStyleSheet("""
            QWidget { background-color: #0b0a12; color: #e8e8f0; font-family: 'Segoe UI'; }
            QLineEdit { 
                background-color: rgba(45, 35, 60, 0.6); 
                border: 1px solid rgba(108, 92, 231, 0.3); 
                padding: 8px; border-radius: 4px; color: #e8e8f0;
            }
            QLineEdit:focus { border: 1px solid #ff7aa2; }
            QLineEdit::placeholder { color: #9a9aae; }
            QPushButton { 
                background-color: rgba(255, 122, 162, 0.12); 
                border: 1px solid rgba(255, 122, 162, 0.35); 
                color: #ff7aa2; padding: 8px; border-radius: 4px; font-weight: 500;
            }
            QPushButton:hover { 
                background-color: rgba(255, 122, 162, 0.22); 
                border: 1px solid #ff4d88; 
            }
            QPushButton:pressed { background-color: rgba(255, 77, 136, 0.35); }
            QTextEdit { 
                background-color: rgba(18, 11, 26, 0.8); 
                border: 1px solid rgba(108, 92, 231, 0.25); 
                font-family: 'Consolas'; font-size: 11px; color: #c8c8d8;
            }
            QLabel { color: #ff7aa2; font-weight: 600; }
            QScrollArea { background-color: #0b0a12; border: none; }
        """)
        
        layout = QVBoxLayout()
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(3)

        layout.addWidget(QLabel("Blocklist Management:"))
        blocklist_row = QHBoxLayout()
        self.edit_list_btn = QPushButton("📝 Edit General Blocklist")
        self.edit_ignore_btn = QPushButton("📝 Edit Ignore List")
        blocklist_row.addWidget(self.edit_list_btn)
        blocklist_row.addWidget(self.edit_ignore_btn)
        layout.addLayout(blocklist_row)

        filter_row = QHBoxLayout()
        self.game_filter_btn = QPushButton(self._get_game_filter_label())
        self.game_filter_btn.setStyleSheet("""
            QPushButton { background-color: rgba(243, 156, 18, 0.2); border: 1px solid rgba(243, 156, 18, 0.5); color: #f1c40f; font-weight: bold; padding: 10px; border-radius: 4px; }
            QPushButton:hover { background-color: rgba(243, 156, 18, 0.35); border: 1px solid #f39c12; }
        """)
        self.ipset_btn = QPushButton(self._get_ipset_label())
        self.ipset_btn.setStyleSheet("""
            QPushButton { background-color: rgba(0, 210, 211, 0.2); border: 1px solid rgba(0, 210, 211, 0.5); color: #00d2d3; font-weight: bold; padding: 10px; border-radius: 4px; min-width: 60px; }
            QPushButton:hover { background-color: rgba(0, 210, 211, 0.35); border: 1px solid #00d2d3; }
            QPushButton:pressed { background-color: rgba(0, 210, 211, 0.45); }
            QPushButton:focus { outline: none; }
        """)
        filter_row.addWidget(self.game_filter_btn)
        filter_row.addWidget(self.ipset_btn)
        layout.addLayout(filter_row)

        layout.addSpacing(4)
        layout.addWidget(QLabel("Network Utilities:"))
        self.clear_discord_btn = QPushButton("🧹 Clear Discord Cache")
        self.clear_discord_btn.setStyleSheet("""
            QPushButton { background-color: rgba(50, 90, 180, 0.25); border: 1px solid rgba(70, 130, 255, 0.5); color: #7aa2ff; font-weight: bold; padding: 8px; border-radius: 4px; }
            QPushButton:hover { background-color: rgba(70, 130, 255, 0.35); border: 1px solid #5a8fff; }
        """)
        layout.addWidget(self.clear_discord_btn)
        self.youtube_ws_btn = QPushButton(self._get_youtube_ws_label())
        self.youtube_ws_btn.setStyleSheet("""
            QPushButton { background-color: rgba(255, 23, 68, 0.18); border: 1px solid #ff1744; color: #ff4d6d; font-weight: bold; padding: 8px; border-radius: 4px; }
            QPushButton:hover { background-color: rgba(255, 23, 68, 0.32); border: 1px solid #ff5252; color: #ff6b81; }
            QPushButton:pressed { background-color: rgba(255, 23, 68, 0.45); border: 1px solid #ff8a9a; }
        """)
        layout.addWidget(self.youtube_ws_btn)

        layout.addSpacing(4)
        layout.addWidget(QLabel("MTPROTO PROXY:"))
        host_port_layout = QHBoxLayout()
        host_port_layout.addWidget(QLabel("Host:"))
        self.tg_host_input = QLineEdit()
        self.tg_host_input.setPlaceholderText("127.0.0.1")
        self.tg_host_input.setText("127.0.0.1")
        host_port_layout.addWidget(self.tg_host_input)
        host_port_layout.addWidget(QLabel("Port:"))
        self.tg_port_input = QLineEdit()
        self.tg_port_input.setPlaceholderText("1443")
        self.tg_port_input.setText("1443")
        host_port_layout.addWidget(self.tg_port_input)
        layout.addLayout(host_port_layout)

        secret_layout = QHBoxLayout()
        secret_layout.addWidget(QLabel("Secret:"))
        self.tg_secret_input = QLineEdit()
        self.tg_secret_input.setPlaceholderText(tools.generate_secret())
        self.tg_secret_input.setText(tools.generate_secret())
        secret_layout.addWidget(self.tg_secret_input)
        self.copy_secret_btn = QPushButton("Open in TG")
        self.copy_secret_btn.setFixedWidth(110)
        self.copy_secret_btn.setStyleSheet("""
            QPushButton { background-color: rgba(42, 171, 228, 0.25); border: 1px solid #26a5e4; color: #7dd3f0; font-weight: bold; padding: 8px; border-radius: 4px; }
            QPushButton:hover { background-color: rgba(110, 205, 255, 0.35); border: 1px solid #4fc3f0; }
        """)
        secret_layout.addWidget(self.copy_secret_btn)
        layout.addLayout(secret_layout)

        self.mtproto_toggle_btn = QPushButton("START")
        self.mtproto_toggle_btn.setStyleSheet(self._MTPROTO_START_STYLE)
        self._mtproto_busy = False
        layout.addWidget(self.mtproto_toggle_btn)

        layout.addSpacing(4)
        layout.addWidget(QLabel("DNS Optimizer & Tester:"))
        dns_input_layout = QHBoxLayout()
        self.dns_input = QLineEdit()
        self.dns_input.setPlaceholderText("Enter IP (e.g. 1.1.1.1)")
        self.test_dns_btn = QPushButton("Test")
        dns_input_layout.addWidget(self.dns_input)
        dns_input_layout.addWidget(self.test_dns_btn)
        layout.addLayout(dns_input_layout)

        dns_ctrl_layout = QHBoxLayout()
        self.dns_best_btn = QPushButton("⚡ Find Best")
        self.reset_dns_btn = QPushButton("🔄 Reset DNS")
        dns_ctrl_layout.addWidget(self.dns_best_btn)
        dns_ctrl_layout.addWidget(self.reset_dns_btn)
        layout.addLayout(dns_ctrl_layout)

        self.apply_dns_btn = QPushButton("✅ Apply Best DNS")
        self.apply_dns_btn.hide()
        layout.addWidget(self.apply_dns_btn)

        layout.addSpacing(4)
        layout.addWidget(QLabel("IPv6:"))
        if self._ipv6_on:
            self.ipv6_toggle_btn = QPushButton("Turn OFF")
            self.ipv6_toggle_btn.setStyleSheet("""
                QPushButton { background-color: rgba(180, 60, 80, 0.4); border: 1px solid rgba(255, 85, 85, 0.4); color: #ff6b6b; font-weight: bold; padding: 8px; border-radius: 4px; }
                QPushButton:hover { background-color: rgba(255, 77, 136, 0.3); border: 1px solid #ff4d88; }
            """)
        else:
            self.ipv6_toggle_btn = QPushButton("Turn ON")
            self.ipv6_toggle_btn.setStyleSheet("""
                QPushButton { background-color: rgba(45, 80, 60, 0.5); border: 1px solid rgba(123, 237, 159, 0.4); color: #7bed9f; font-weight: bold; padding: 8px; border-radius: 4px; }
                QPushButton:hover { background-color: rgba(46, 213, 115, 0.25); border: 1px solid #2ed573; }
            """)
        layout.addWidget(self.ipv6_toggle_btn)
        
        ipv6_warning = QLabel("⚠️ turn off if bypass does not work")
        ipv6_warning.setStyleSheet("color: #ff6b6b; font-size: 10px;")
        layout.addWidget(ipv6_warning)

        layout.addSpacing(4)
        self.traffic_label = QLabel("📊 TRAFFIC | UP: 0.0 KB/s | DOWN: 0.0 KB/s")
        self.traffic_label.setStyleSheet("color: #50fa7b; font-family: 'Consolas'; font-size: 12px;")
        layout.addWidget(self.traffic_label)
        layout.addStretch(0)

        # лог — снизу, растёт с окном, скролла нигде нет
        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setMinimumHeight(150)

        self.log_area.setStyleSheet("""
            QTextEdit { background-color: rgba(18, 11, 26, 0.9); border: 1px solid rgba(108, 92, 231, 0.4); font-family: 'Consolas'; font-size: 11px; color: #c8c8d8; }
        """)
        layout.addWidget(self.log_area, 1)
        self.setLayout(layout)

        self.edit_list_btn.clicked.connect(self.open_list_editor)
        self.edit_ignore_btn.clicked.connect(self.open_ignore_editor)
        self.test_dns_btn.clicked.connect(self.run_custom_dns_test)
        self.dns_best_btn.clicked.connect(self.run_best_dns_test)
        self.reset_dns_btn.clicked.connect(self.run_reset_dns)
        self.apply_dns_btn.clicked.connect(self.apply_best_dns)
        self.mtproto_toggle_btn.clicked.connect(self.toggle_mtproto_proxy)
        self.copy_secret_btn.clicked.connect(self.open_proxy_link)
        self.ipv6_toggle_btn.clicked.connect(self.toggle_ipv6)
        self.clear_discord_btn.clicked.connect(self.clear_discord_cache)
        self.game_filter_btn.clicked.connect(self.toggle_game_filter)
        self.ipset_btn.clicked.connect(self.toggle_ipset)
        self.youtube_ws_btn.clicked.connect(self.toggle_youtube_ws)

        self.log_append(f"📄 Лог: {LOG_FILE}")

    def toggle_ipv6(self):
        new_state = not self._ipv6_on
        self.ipv6_toggle_btn.setEnabled(False)

        def _work():
            if new_state:
                ok = tools.enable_ipv6()
            else:
                ok = tools.disable_ipv6()
            # реестра (DisabledComponents) мало: он действует только после
            # перезагрузки, а интерфейсы продолжают работать, затем _sync_ipv6_btn
            # считает это «самовключением». Дёргаем netsh в фоне — по числу
            # интерфейсов это десятки subprocess-вызовов, в GUI они морозили окно.
            for name in tools.get_ipv6_interface_names():
                tools.set_ipv6_interface(name, new_state)
            return ok

        def _done(ok, err):
            self.ipv6_toggle_btn.setEnabled(True)
            if err is not None or not ok:
                self.log_append("IPv6: не удалось изменить (нужны права администратора)", "red")
                return
            self.log_append("IPv6 enabled" if new_state else "IPv6 disabled")
            self._ipv6_on = new_state
            state.save_state(ipv6_enabled=self._ipv6_on,
                             ipv6_user_disabled=not self._ipv6_on)
            self._ipv6_reapplied = False
            self._ipv6_sync_warned = False
            if self._ipv6_on:
                self.ipv6_toggle_btn.setText("Turn OFF")
                self.ipv6_toggle_btn.setStyleSheet("""
                    QPushButton { background-color: rgba(180, 60, 80, 0.4); border: 1px solid rgba(255, 85, 85, 0.4); color: #ff6b6b; font-weight: bold; padding: 10px; border-radius: 4px; }
                    QPushButton:hover { background-color: rgba(255, 77, 136, 0.3); border: 1px solid #ff4d88; }
                """)
            else:
                self.ipv6_toggle_btn.setText("Turn ON")
                self.ipv6_toggle_btn.setStyleSheet("""
                    QPushButton { background-color: rgba(45, 80, 60, 0.5); border: 1px solid rgba(123, 237, 159, 0.4); color: #7bed9f; font-weight: bold; padding: 10px; border-radius: 4px; }
                    QPushButton:hover { background-color: rgba(46, 213, 115, 0.25); border: 1px solid #2ed573; }
                """)
            self.log_append("Restart required for changes to take effect")

        self._run_bg(_work, _done)

    def _get_game_filter_label(self):
        mode = tools.get_game_filter_mode()
        return {"disabled": "OFF", "all": "TCP+UDP", "tcp": "TCP", "udp": "UDP"}.get(mode, "OFF")

    def _get_ipset_label(self):
        return tools.get_ipset_status()

    def _get_youtube_ws_label(self):
        return tools.get_youtube_ws_label()

    def toggle_game_filter(self):
        current = tools.get_game_filter_mode()
        order = ["disabled", "all", "tcp", "udp"]
        next_mode = order[(order.index(current) + 1) % 4]
        if not tools.set_game_filter_mode(next_mode):
            self.log_append(f"[GameFilter] Warning: verification failed for {next_mode}", "red")
        self.game_filter_btn.setText(self._get_game_filter_label())
        state.save_state(game_filter_mode=next_mode)
        self.log_append(f"GameFilter: {next_mode}")
        self.log_append("Restart required to apply")

    def toggle_ipset(self):
        current = tools.get_ipset_status()
        order = ["any", "none", "loaded"]
        next_mode = order[(order.index(current) + 1) % 3]
        if tools.set_ipset_mode(next_mode):
            self.ipset_btn.setText(self._get_ipset_label())
            state.save_state(ipset_mode=next_mode)
            self.log_append(f"IPSet: {next_mode}")
        else:
            self.log_append(f"[IPSet] Failed to switch to {next_mode}", "red")
        self.log_append("Restart required to apply")

    def toggle_youtube_ws(self):
        current = tools.get_youtube_ws_mode()
        order = list(tools.YOUTUBE_WS_MODES)
        next_mode = order[(order.index(current) + 1) % len(order)] if current in order else order[0]
        if tools.set_youtube_ws_mode(next_mode):
            self.youtube_ws_btn.setText(self._get_youtube_ws_label())
            self.log_append(f"YouTube WS: {next_mode}")
        else:
            self.log_append(f"[YouTube WS] Failed to switch to {next_mode}", "red")
        self.log_append("Restart required to apply")

    def clear_discord_cache(self):
        self.log_append("Clearing Discord cache...")
        def _task():
            result = tools.clear_discord_cache()
            self.log_append(f"[Discord] {result}")
        threading.Thread(target=_task, daemon=True).start()

    def open_proxy_link(self):
        # та же защита от повторного клика, что и у toggle
        if getattr(self, "_mtproto_busy", False):
            return
        self._mtproto_busy = True
        self.mtproto_toggle_btn.setEnabled(False)
        host = self.tg_host_input.text().strip() or "127.0.0.1"
        port = self.tg_port_input.text().strip() or "1443"
        secret = self.tg_secret_input.text().strip() or tools.generate_secret()
        link = f"tg://proxy?server={host}&port={port}&secret={secret}"
        self.log_append("Starting MTPROTO proxy...")
        def _task():
            try:
                if not tools.is_mtproto_proxy_running(port=int(port), host=host):
                    ok = tools.start_mtproto_proxy(port=int(port), host=host, secret=secret)
                    if not ok:
                        self.log_append(f"Failed to start MTPROTO proxy on {host}:{port}", "red")
                        return
                state.save_state(mtproto_enabled=True, mtproto_port=port, mtproto_host=host, mtproto_secret=secret)
                _post_slot(self, "_open_proxy_url", Q_ARG(str, link))
            except Exception as e:
                self.log_append(f"ERROR: {e}", "red")
            finally:
                # tcp-проба порта (до 0.5с на адрес) раньше шла в GUI-потоке
                # внутри _finalize_mtproto — считаем её здесь, в воркере.
                try:
                    final_running = tools.is_mtproto_proxy_running(port=port, host=host)
                except Exception:
                    final_running = False
                QMetaObject.invokeMethod(self, "_finalize_mtproto",
                                         Qt.QueuedConnection,
                                         Q_ARG(bool, final_running))
        threading.Thread(target=_task, daemon=True).start()

    @pyqtSlot(str)
    def _open_proxy_url(self, link):
        if not QDesktopServices.openUrl(QUrl(link)):
            self.log_append(f"Failed to open link: {link}", "red")
        else:
            self.log_append("Opening Telegram...")

    def toggle_mtproto_proxy(self):
        # таймаут: пока вкл/выкл в процессе, повторные клики игнорируем
        if getattr(self, "_mtproto_busy", False):
            return
        try:
            port = int(self.tg_port_input.text().strip() or "1443")
        except ValueError:
            self.log_append(f"Invalid port: {self.tg_port_input.text().strip()}", "red")
            return
        host = self.tg_host_input.text().strip() or "127.0.0.1"
        secret = self.tg_secret_input.text().strip() or tools.generate_secret()

        # только disable (кнопка сереет через :disabled в стеке), без изменения
        # текста/размера — иначе кнопка «прыгает» из-за смены padding
        self._mtproto_busy = True
        self.mtproto_toggle_btn.setEnabled(False)

        if self.mtproto_toggle_btn.text() == "STOP":
            self.log_append("Stopping MTPROTO proxy...")
            def do_stop():
                try:
                    tools.stop_mtproto_proxy(port=port, host=host)
                    state.save_state(mtproto_enabled=False)
                    self.log_append("MTPROTO proxy stopped", "green")
                except Exception as e:
                    self.log_append(f"ERROR: {e}", "red")
                finally:
                    try:
                        final_running = tools.is_mtproto_proxy_running(port=port, host=host)
                    except Exception:
                        final_running = False
                    _post_slot(self, "_finalize_mtproto", Q_ARG(bool, final_running))
            threading.Thread(target=do_stop, daemon=True).start()
        else:
            self.log_append("Starting MTPROTO proxy...")
            def do_start():
                try:
                    ok = tools.start_mtproto_proxy(port=port, host=host, secret=secret)
                    if ok:
                        state.save_state(
                            mtproto_enabled=True,
                            mtproto_port=port,
                            mtproto_host=host,
                            mtproto_secret=secret
                        )
                        self.log_append("MTPROTO proxy started", "green")
                    else:
                        self.log_append(f"Failed to start MTPROTO proxy on {host}:{port}", "red")
                except Exception as e:
                    self.log_append(f"ERROR: {e}", "red")
                finally:
                    try:
                        final_running = tools.is_mtproto_proxy_running(port=port, host=host)
                    except Exception:
                        final_running = False
                    _post_slot(self, "_finalize_mtproto", Q_ARG(bool, final_running))
            threading.Thread(target=do_start, daemon=True).start()

    @pyqtSlot(bool)
    def _finalize_mtproto(self, running):
        """Разблокирует кнопку прокси после вкл/выкл. tcp-проба уже сделана
        рабочим потоком: в GUI больше не ждём socket.connect с таймаутом."""
        self._mtproto_busy = False
        self.mtproto_toggle_btn.setEnabled(True)
        if running:
            self.mtproto_toggle_btn.setText("STOP")
            self.mtproto_toggle_btn.setStyleSheet(self._MTPROTO_STOP_STYLE)
        else:
            self.mtproto_toggle_btn.setText("START")
            self.mtproto_toggle_btn.setStyleSheet(self._MTPROTO_START_STYLE)

    def open_list_editor(self):
        self._open_editor("general")

    def open_ignore_editor(self):
        self._open_editor("ignore")

    def _open_editor(self, list_type):
        attr = "list_editor" if list_type == "general" else "ignore_list_editor"
        editor = getattr(self, attr, None)
        if editor is None or not editor.isVisible():
            editor = ListEditorWindow(self.restart_func, list_type)
            setattr(self, attr, editor)
            editor.show()
            _wake_taskbar_tagging()  # новое окно на панели задач
            qr = editor.frameGeometry()
            cp = QApplication.desktop().availableGeometry().center()
            qr.moveCenter(cp)
            editor.move(qr.topLeft())
        editor.activateWindow()
        editor.raise_()

    def closeEvent(self, event):
        # Окно НЕ уничтожается: close → hide (переиспользуется через tools_window).
        # Статистику (update_stats/timer) НЕ гасим — иначе при повторном открытии
        # счётчик трафика мёртв. Лог чистим (экономия RAM), как при hideEvent.
        self.log_area.clear()
        super().closeEvent(event)

    def hideEvent(self, event):
        """Окно прячется (в трей), но НЕ удаляется — объект NetworkToolsWindow
        живёт между открытиями, а QTextEdit (log_area) копит весь лог после fix.
        clear() освобождает QTextDocument, чтобы память не «застревала» на +12 МБ
        при повторных открытиях меню без полного закрытия приложения."""
        try:
            self.log_area.clear()
        except Exception:
            pass
        # Запоминаем позицию окна: восстановим при следующем открытии и между
        # запусками (state.json). Пишем на hide, а не на move — иначе state
        # сохранялся бы десятки раз за время перетаскивания.
        try:
            state.save_state(tools_win_x=self.x(), tools_win_y=self.y())
        except Exception:
            pass
        # Скрытое окно: нет смысла обновлять 1 Гц. Интервал таймера 5с
        # (счётчик get_traffic_stats позволяет паузу — базовый _last_io живёт),
        # «шпильку» гигантского дельта-значения гасим в showEvent.
        try:
            self.timer.setInterval(5000)
        except Exception:
            pass
        super().hideEvent(event)

    def showEvent(self, event):
        super().showEvent(event)
        # Вернуть окно туда, где его оставили (позиция сохранена в hideEvent).
        # Восстанавливаем только если точка реально попадает на существующий
        # монитор — иначе после отключения второго экрана окно уехало бы за
        # пределы видимой области.
        try:
            st = state.load_state()
            wx, wy = st.get("tools_win_x"), st.get("tools_win_y")
            if isinstance(wx, int) and isinstance(wy, int):
                for scr in QApplication.screens():
                    if scr.availableGeometry().contains(QPoint(wx, wy)):
                        self.move(wx, wy)
                        break
        except Exception as e:
            logging.warning(f"[tools] restore window pos: {e}")
        # Окно открыли — сразу приводим кнопку IPv6 к реальному состоянию:
        # пока окно было скрыто, _sync_ipv6_btn не вызывался (см. update_stats).
        self._ipv6_check_accum = 0
        self._schedule_ipv6_sync()
        # Скрытый период копили 5с-дельту: обновим базу _last_io молча, чтобы
        # первый показ не показал гигантскую «шпильку» KB/s за 5с.
        try:
            self.timer.setInterval(1000)
            tools.get_traffic_stats()
        except Exception:
            pass

    def update_stats(self):
        up, down = tools.get_traffic_stats()
        text = f"TRAFFIC | UP: {up} KB/s | DOWN: {down} KB/s"
        if self.traffic_label.text() != text:
            self.traffic_label.setText(text)
        # psutil.net_if_stats/addrs в _sync_ipv6_btn (и возможный netsh-откат)
        # ушли в фон; в GUI остался только дешёвый счётчик трафика.
        if not self.isVisible():
            return
        self._ipv6_check_accum = getattr(self, "_ipv6_check_accum", 0) + 1
        if self._ipv6_check_accum >= 30:
            self._ipv6_check_accum = 0
            self._schedule_ipv6_sync()

    def _sync_ipv6_btn(self):
        """Keep the IPv6 toggle in sync with the REAL system state (button must not lie)."""
        real_enabled = tools.real_ipv6_enabled()
        if real_enabled == self._ipv6_on:
            self._ipv6_sync_warned = False
            return
        # Пользователь явно выключал IPv6, но система снова его включила
        # (Windows сбрасывает DisabledComponents после крупного обновления).
        # Возвращаем отключку: один раз за запуск, чтобы не спамить в лог.
        intent_disabled = bool(
            state.load_state().get("ipv6_user_disabled", False))
        if intent_disabled and real_enabled and not getattr(
                self, "_ipv6_reapplied", False):
            self._ipv6_reapplied = True
            if tools.disable_ipv6():
                for name in tools.get_ipv6_interface_names():
                    tools.set_ipv6_interface(name, False)
                self._ipv6_sync_warned = True
                self.log_append(
                    "IPv6: система снова включила IPv6 (сброс после обновления "
                    "Windows) — отключаем заново")
                return
        # Расхождение: реестровая отключка IPv6 (DisabledComponents) применяется
        # только после перезагрузки Windows, поэтому кнопку НЕ откатываем —
        # она отражает выбранный режим. Просто уведомляем об этом один раз.
        if not getattr(self, "_ipv6_sync_warned", False):
            self._ipv6_sync_warned = True
            self.log_append("IPv6: смена режима вступит в силу после перезагрузки Windows (кнопка показывает выбранный режим)")

    def run_custom_dns_test(self):
        dns = self.dns_input.text().strip()
        if not dns:
            return
        self.test_dns_btn.setEnabled(False)
        self.log_area.append(f"Pinging {dns}...")

        def _work():
            res = tools.get_ping(dns)

            def _apply():
                self.log_area.append(f"DNS {dns}: {res} ms")
                if isinstance(res, (float, int)):
                    self.best_dns_found = dns
                    self.apply_dns_btn.show()
                self.test_dns_btn.setEnabled(True)

            _post_to_gui(self._bridge, _apply)

        threading.Thread(target=_work, daemon=True).start()

    def run_best_dns_test(self):
        # find_best_dns делает nslookup×8 + пинги с таймаутами — в UI-потоке это
        # морозило окно, поэтому уводим в фон, а результат возвращаем в GUI-поток
        # через мост (QueuedConnection), как это делают Start/Stop и MTProto.
        if self._dns_busy:
            return
        self._dns_busy = True
        self.dns_best_btn.setEnabled(False)
        self.log_area.append("Scanning DNS...")

        def _work():
            ips, info = tools.find_best_dns()

            def _apply():
                self.log_area.append(f"Best: {info}")
                if ips:
                    self.best_dns_found = ips
                    self.apply_dns_btn.show()
                self.dns_best_btn.setEnabled(True)
                self._dns_busy = False

            _post_to_gui(self._bridge, _apply)

        threading.Thread(target=_work, daemon=True).start()

    def apply_best_dns(self):
        best = self.best_dns_found
        if not best:
            return
        # set_system_dns = 1-2 вызова netsh (~100-300 мс каждый): в GUI-потоке
        # окно замирало. Кнопку гасим на время работы, результат пишем в лог.
        self.apply_dns_btn.setEnabled(False)

        def _done(res, err):
            s, i = res if res else (False, str(err))
            self.log_area.append(f"DNS Set: {s} ({i})")
            self.apply_dns_btn.hide()
            self.apply_dns_btn.setEnabled(True)

        self._run_bg(lambda: tools.set_system_dns(best), _done)

    def run_reset_dns(self):
        self.reset_dns_btn.setEnabled(False)

        def _done(res, err):
            s, i = res if res else (False, str(err))
            self.log_area.append(f"DNS Reset: {s} ({i})")
            self.reset_dns_btn.setEnabled(True)

        self._run_bg(tools.reset_system_dns, _done)


tools_window = None


def _taskbar_structures():
    """GUID/PROPVARIANT/PROPERTYKEY собираются ОДИН раз: раньше каждые 2с
    tag_timer заново строил ctypes-классы внутри try (Structure-definitions
    и GUID-константы), хотя окна метятся однократно."""
    cached = getattr(_taskbar_structures, "_c", None)
    if cached is not None:
        return cached
    from ctypes import Structure, Union, c_wchar_p, c_ulonglong
    from ctypes import wintypes

    class GUID(Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", wintypes.BYTE * 8)]

    class PROPERTYKEY(Structure):
        _fields_ = [("fmtid", GUID), ("pid", wintypes.DWORD)]

    class _PV_UNION(Union):
        # Реальный PROPVARIANT = 24 байта: union занимает 16 байт (DECIMAL),
        # иначе GetValue/SetValue читают/пишут за пределами структуры.
        _fields_ = [("pwszVal", c_wchar_p), ("_pad", c_ulonglong * 2)]

    class PROPVARIANT(Structure):
        _anonymous_ = ("_u",)
        _fields_ = [("vt", wintypes.WORD),
                    ("wReserved1", wintypes.WORD),
                    ("wReserved2", wintypes.WORD),
                    ("wReserved3", wintypes.WORD),
                    ("_u", _PV_UNION)]

    cached = dict(
        GUID=GUID, PROPERTYKEY=PROPERTYKEY, PROPVARIANT=PROPVARIANT,
        IID_IPropertyStore=GUID(
            0x886d8eeb, 0x8cf2, 0x4446,
            (0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99)),
        PKEY_AppUserModel_ID=PROPERTYKEY(
            GUID(0x9f4c2855, 0x9f79, 0x4b39,
                 (0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0x03)), 5),
        # Windows использует RelaunchDisplayNameResource ТОЛЬКО вместе с
        # RelaunchCommand: если одной из парных property нет — игнорируются обе.
        PKEY_AppUserModel_RelaunchCommand=PROPERTYKEY(
            GUID(0x9f4c2855, 0x9f79, 0x4b39,
                 (0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0x03)), 2),
        PKEY_AppUserModel_RelaunchDisplayNameResource=PROPERTYKEY(
            GUID(0x9f4c2855, 0x9f79, 0x4b39,
                 (0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0x03)), 4),
    )
    _taskbar_structures._c = cached
    return cached


_tag_idle_passes = {"n": 0}


def _relaunch_command():
    """Команда перезапуска для пары AppUserModel.Relaunch* (см. docs:
    RelaunchCommand и RelaunchDisplayNameResource задаются только вместе)."""
    exe = sys.executable
    parts = [f'"{exe}"']
    if not getattr(sys, 'frozen', False) and sys.argv:
        script = os.path.abspath(sys.argv[0])
        parts.append(f'"{script}"')
    return ' '.join(parts)


def _tag_top_windows():
    """Проставляет каждому верхнеуровневому окну AppUserModelID и явное имя
    группы через SHGetPropertyStoreForWindow: PKEY_AppUserModel_ID и
    PKEY_AppUserModel_RelaunchDisplayNameResource. Без ID ПКМ-меню панели задач
    берёт имя из exe и пишет «python»; без display name Windows склеивает
    FileDescription из version.py + «Application». С тегами — «Sakura Flow».

    Возвращает число заново помеченных окон: tag_timer глушится после нескольких
    «пустых» проходов и возобновляется через _wake_taskbar_tagging при
    создании новых окон."""
    try:
        from ctypes import (CFUNCTYPE, byref, cast, POINTER, windll, c_void_p,
                            c_long, c_ulong)

        s = _taskbar_structures()
        PROPERTYKEY, PROPVARIANT = s["PROPERTYKEY"], s["PROPVARIANT"]
        IID_IPropertyStore = s["IID_IPropertyStore"]
        PKEY_AppUserModel_ID = s["PKEY_AppUserModel_ID"]
        PKEY_AppUserModel_Command = s[
            "PKEY_AppUserModel_RelaunchCommand"]
        PKEY_AppUserModel_DisplayName = s[
            "PKEY_AppUserModel_RelaunchDisplayNameResource"]
        relaunch_cmd = _relaunch_command()

        tagged = 0
        for w in QApplication.topLevelWidgets():
            if not w.isWindow() or getattr(w, "_taskbar_tagged", False):
                continue
            hwnd = int(w.winId())
            if not hwnd:
                continue
            ps = c_void_p()
            hr = windll.shell32.SHGetPropertyStoreForWindow(
                hwnd, byref(IID_IPropertyStore), byref(ps))
            if hr != 0 or not ps.value:
                continue
            vtbl = None
            try:
                vtbl = cast(ps, POINTER(POINTER(c_void_p))).contents
                pv = PROPVARIANT()
                pv.vt = 31  # VT_LPWSTR
                setvalue = cast(vtbl[6], CFUNCTYPE(
                    c_long, c_void_p, POINTER(PROPERTYKEY), POINTER(PROPVARIANT)))
                commit = cast(vtbl[7], CFUNCTYPE(c_long, c_void_p))
                # PKEY_AppUserModel_ID: свой ID вместо «python» в меню панели задач.
                pv.pwszVal = _APP_ID
                setvalue(ps, byref(PKEY_AppUserModel_ID), byref(pv))
                # Парные Relaunch-свойства: без команды Windows игнорирует и
                # display name, и подпись остаётся «Sakura Flow Application».
                pv.pwszVal = relaunch_cmd
                setvalue(ps, byref(PKEY_AppUserModel_Command), byref(pv))
                pv.pwszVal = _APP_DISPLAY_NAME
                setvalue(ps, byref(PKEY_AppUserModel_DisplayName), byref(pv))
                commit(ps)
                w._taskbar_tagged = True
                tagged += 1
            finally:
                if vtbl:
                    release = cast(vtbl[2], CFUNCTYPE(c_ulong, c_void_p))
                    release(ps)
        return tagged
    except Exception as e:
        logging.warning(f"[TASKBAR] tag windows: {e}")
        return 0


def _wake_taskbar_tagging():
    """Новое окно на подходе — включить/сбросить тег-таймер, если он был
    погашен после серии пустых проходов."""
    _tag_idle_passes["n"] = 0
    t = globals().get("_tag_timer")
    if t is not None and not t.isActive():
        t.start(2000)


def open_tools(restart_func):
    global tools_window
    if tools_window is None:
        tools_window = NetworkToolsWindow(restart_func)
        _wake_taskbar_tagging()
    tools_window.show()
    tools_window.activateWindow()


class StickyMenu(QMenu):
    """Tray menu that stays open when an item is clicked."""
    def mouseReleaseEvent(self, event):
        action = self.actionAt(event.pos())
        if action is not None and not action.isSeparator():
            action.activate(QAction.Trigger)
            event.accept()
            return
        super().mouseReleaseEvent(event)


def _show_first_run():
    from PyQt5.QtCore import Qt
    from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QLabel, QCheckBox,
                                 QPushButton)

    class _ReadBlock(QDialog):
        """Диалог, который нельзя закрыть Esc/крестиком — только через «Принять»."""
        def reject(self):
            pass

    first_run_html = (
        "<b>🌸 Sakura Flow запущен</b><br><br>"
    "Приложение свернуто в <b>системный трей</b> (область уведомлений рядом с часами).<br><br>"
    "<b>1.</b> Нажми на иконку сакуры в трее, чтобы открыть меню.<br>"
    "<b>2.</b> Выбери <b>Start</b> — включится обход блокировок.<br><br>"
    "<b>Рекомендуемые параметры</b> (<i>Network Tools → GameFilter / IPSet</i>):<br>"
    "&nbsp;&nbsp;• <b>GameFilter:</b> TCP+UDP<br>"
    "&nbsp;&nbsp;• <b>IPSet:</b> any<br><br>"
    "<b>YouTube WS</b>:<br>"
    "&nbsp;&nbsp;• <b>ws-disorder</b> — основной режим (включён по умолчанию)<br>"
    "&nbsp;&nbsp;• <b>ws-disorder2</b> / <b>ws-fake</b> — запасные режимы, если основной не помогает<br>"
    "&nbsp;&nbsp;• <b>disabled</b> — отключить обработку YouTube WebSocket<br><br>"
    "<b>Настройка Telegram:</b><br>"
    "<b>1.</b> Открой <b>Network Tools</b>.<br>"
    "<b>2.</b> Нажми <b>Open in TG</b> — прокси запустится сам и откроет ссылку в Telegram.<br>"
    "<b>3.</b> Подтверди подключение кнопкой <b>Connect</b>."
    )
    dlg = _ReadBlock()
    dlg.setWindowTitle("Sakura Flow")
    dlg.setWindowIcon(_app_icon())
    dlg.setModal(True)
    dlg.setFixedWidth(480)
    # без крестика и без закрытия по Esc — читать придётся
    dlg.setWindowFlags(Qt.Window | Qt.CustomizeWindowHint | Qt.WindowTitleHint)
    lay = QVBoxLayout()
    label = QLabel(first_run_html)
    label.setTextFormat(Qt.RichText)
    label.setWordWrap(True)
    lay.addWidget(label)

    check = QCheckBox("Я прочитал(а) и понял(а) инструкцию")
    lay.addWidget(check)

    btn_ok = QPushButton("Принять")
    btn_ok.setEnabled(False)
    btn_ok.setMinimumHeight(36)
    lay.addWidget(btn_ok)
    dlg.setLayout(lay)

    def on_toggle():
        btn_ok.setEnabled(check.isChecked())

    check.toggled.connect(on_toggle)
    btn_ok.clicked.connect(dlg.accept)

    dlg.exec_()
    state.save_state(first_run=False)


def create_tray_app(bat_files, register_sleep_handler=None):
    logging.info("[TRAY] creating QApplication...")
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setWindowIcon(_app_icon())
    pal = app.palette()
    pal.setColor(QPalette.PlaceholderText, QColor("#9a9aae"))
    app.setPalette(pal)

    logging.info("[TRAY] creating tray icon...")
    tray = QSystemTrayIcon(_app_icon())
    tray.setToolTip("Sakura flow")
    tray.show()
    logging.info("[TRAY] tray shown")

    app_state = state.load_state()
    if app_state.get("first_run", False):
        logging.info("[TRAY] first run detected, scheduling welcome box")
        QTimer.singleShot(500, _show_first_run)

    logging.info("[TRAY] building menu...")
    menu = StickyMenu()
    menu.setStyleSheet("""
        QMenu { background-color: #0f0a12; color: #ffffff; border: 1px solid #3d1b28; font-size: 14px; }
        QMenu::item { padding: 8px 32px 8px 12px; }
        QMenu::item:selected { background-color: #2d1621; }
        QMenu::separator { height: 1px; background: #3d1b28; margin: 4px; }
    """)

    if register_sleep_handler:
        app_state = state.load_state()
        current_bat = app_state.get("last_bat")
        bat_path = None
        for b in bat_files:
            if b.stem == current_bat:
                bat_path = b
                break
        def restart_for_wake():
            if bat_path:
                service.restart_service(bat_path, bat_path.stem)
        register_sleep_handler(restart_for_wake, current_bat)

    def quick_restart():
        app_state = state.load_state()
        if app_state["last_bat"]:
            for b in bat_files:
                if b.stem == app_state["last_bat"]:
                    # force=True: quick_restart зовут из Network Tools после смены
                    # списков/ipset/DNS — нужен РЕАЛЬНЫЙ перезапуск службы, а не
                    # «уже работает, пропусти» (start_service(force=False) после
                    # ребута как раз пропускает пересоздание работающей стратегии).
                    threading.Thread(target=lambda b=b: service.start_service(b, b.stem, force=True), daemon=True).start()
                    break

    # флаг занятости: пока вкл/выкл стратегии в процессе, повторные клики и
    # sync-таймер кнопку НЕ трогают — иначе лейбл «мигает» (Start→Stop→Start).
    # done сигналит, что рабочий поток закончил; _finish вызывается в GUI-потоке:
    # воркер будит его через QMetaObject.invokeMethod(_bridge, "_run") (queued в
    # event loop GUI-потока, thread-safe), sync-таймер — фолбэк, если иначе не дошло.
    _bridge = _GuiBridge()
    _strategy_busy = {"on": False, "done": False, "running": False,
                      "since": 0.0, "seq": 0}
    # Единственный запусковый вызов is_winws_running() в GUI; дальше состояние
    # обновляется фоновым пробингом, а 1-секундный таймер только читает кэш.
    _winws_cached = {"v": tools.is_winws_running()}
    _probe_busy = {"v": False}

    def _finish(running):
        _strategy_busy["on"] = False
        _strategy_busy["done"] = False
        # состояние уже проверено рабочим потоком: в GUI больше не дёргаем
        # psutil.process_iter / tasklist (это давало тиковый микрофриз).
        _winws_cached["v"] = running
        start_btn.setEnabled(True)
        update_start_btn(start_btn, running)

    def _notify_start_failure():
        """Показать пользователю причину, почему winws не поднялся (а не только
        писать в файловый лог)."""
        try:
            detail = service.describe_start_failure()
        except Exception as e:
            detail = f"Не удалось собрать диагностику: {e}"
        logging.error(f"[toggle_strategy] winws не запустился:\n{detail}")
        # Этот метод зовётся из воркера: showMessage — GUI-API, поэтому
        # показываем уведомление через тот же queued-мост.
        def _show():
            try:
                tray.showMessage("Sakura Flow — winws не запустился", detail,
                                 QSystemTrayIcon.Warning, 12000)
            except Exception:
                pass

        _post_to_gui(_bridge, _show)

    def _set_start_btn_pending(btn, starting):
        """Мгновенная реакция на клик, не дожидаясь работы службы.
        Иконку ставим заглушку (не «чек»), чтобы меню не показывало Stop,
        пока winws реально не поднялся. 16x16-заглушка не двигает текст."""
        ph, _ = _start_menu_icons()
        btn.setIcon(ph)
        btn.setText("  ⏳ Starting..." if starting else "  ⏳ Stopping...")
        btn.setEnabled(False)

    def toggle_strategy(btn):
        """Toggle strategy on/off. All slow work (service start/stop) runs in
        background threads so the UI never freezes; completion signals the GUI
        thread via QMetaObject.invokeMethod(_bridge, "_run") — queued
        cross-thread (pyqtSlot исполняется в event loop GUI-потока).

        start/stop теперь БЫСТРЫЕ (см. ИНВАРИАНТ 4 в service.py). Не добавлять в
        _work длинные ожидания: пока идёт стоп, кнопка «залипает» (была жалоба
        «стоп не нажимается»)."""
        if _strategy_busy["on"]:
            return
        # Берём направление из кэша фонового пробинга: решение о pending-тексте
        # принимается в GUI-потоке МГНОВЕННО, без is_winws_running() в клике.
        starting = not _winws_cached["v"]
        _strategy_busy["on"] = True
        _strategy_busy["done"] = False
        _strategy_busy["since"] = time.time()
        seq = _strategy_busy["seq"] + 1
        _strategy_busy["seq"] = seq
        _set_start_btn_pending(btn, starting)

        def _notify_done(running):
            # watchdog уже снял Pending — старый результат не применяем
            if _strategy_busy["seq"] != seq:
                return
            _strategy_busy["done"] = True
            _strategy_busy["running"] = running

            def _apply():
                if _strategy_busy["seq"] != seq:
                    return
                _finish(running)

            _post_to_gui(_bridge, _apply)

        def _work():
            # Направление уже выбрано по кэшу в клике. Повторная проверка
            # is_winws_running() здесь только добавляла ~40мс (tasklist) перед
            # стартом; start_service сам проверит _already_running и не
            # пересоздаст службу зря.
            was_running = not starting
            try:
                if was_running:
                    # stop_service теперь сама удаляет службу и ждёт полного стопа
                    service.stop_service()
                    state.save_state(last_bat=None, stopped=True)
                else:
                    app_state = state.load_state()
                    last_bat = app_state.get("last_bat")
                    bat_path = tools.pick_strategy_bat(bat_files, last_bat)
                    if not bat_path:
                        logging.error("[toggle_strategy] No strategy .bat found")
                        if _strategy_busy["seq"] == seq:
                            _notify_start_failure()
                    else:
                        state.save_state(last_bat=bat_path.stem, stopped=False)
                        if not service.start_service(bat_path, bat_path.stem):
                            if _strategy_busy["seq"] == seq:
                                _notify_start_failure()
            except Exception as e:
                logging.error(f"[toggle_strategy] {'Stop' if was_running else 'Start'} error: {e}")
                if not was_running and _strategy_busy["seq"] == seq:
                    _notify_start_failure()
            finally:
                # успешный start_service не обязан сразу дать RUNNING — берём
                # факт уже здесь, в воркере, и отдаём готовое значение в GUI.
                try:
                    final_running = tools.is_winws_running()
                except Exception:
                    final_running = False
                _notify_done(final_running)

        threading.Thread(target=_work, daemon=True).start()

    def update_start_btn(btn, running, force=False):
        """Update Start button based on winws running state. Обновляется сразу,
        даже когда меню открыто (свежее состояние видно без переоткрытия).
        Защита от «мигания» Start→Stop→Start: при совпадении текста ничего не
        трогаем — повторного setText не происходит. Иконка ВСЕГДА задаётся
        фиксированного 16x16 размера (чек при запуске, прозрачная заглушка при
        стопе), чтобы QMenu не схлопывал колонку иконок и текст не «прыгал»."""
        new_text = "  ⏹️ Stop" if running else "  ⚡ Start"
        if not force and btn.text() == new_text:
            return
        ph, check = _start_menu_icons()
        btn.setIcon(check if running else ph)
        btn.setText(new_text)

    start_btn = QAction("  ⚡ Start", menu)
    update_start_btn(start_btn, _winws_cached["v"], force=True)
    start_btn.triggered.connect(lambda: toggle_strategy(start_btn))
    menu.addAction(start_btn)
    menu.addAction("  🌐 Internet Settings", lambda: subprocess.Popen("control ncpa.cpl", shell=True, creationflags=0x08000000))
    menu.addAction("  🛠️ Network Tools", lambda: open_tools(quick_restart))
    menu.addSeparator()

    autostart_action = menu.addAction("  🔄 Autostart")
    autostart_action.setCheckable(True)
    autostart_action.setChecked(False)
    _autostart_user_set = {"v": False}

    def _set_autostart(enabled):
        # win32com + Планировщик задач — тяжёлый вызов; из GUI-слота он
        # замораживал меню, поэтому и чтение, и запись уходят в фон.
        def _work():
            try:
                if enabled:
                    autostart.enable_autostart()
                else:
                    autostart.disable_autostart()
            except Exception as e:
                logging.error(f"[autostart] toggle: {e}")

        threading.Thread(target=_work, daemon=True).start()

    def _apply_autostart_state(enabled):
        if _autostart_user_set["v"]:
            return
        autostart_action.blockSignals(True)
        autostart_action.setChecked(enabled)
        autostart_action.blockSignals(False)

    def _check_autostart():
        try:
            enabled = autostart.is_autostart_enabled()
        except Exception:
            enabled = False

        def _apply():
            _apply_autostart_state(enabled)

        _post_to_gui(_bridge, _apply)

    def _on_autostart_toggled(chk):
        _autostart_user_set["v"] = True
        _set_autostart(chk)
        # Включили автозапуск — поднимаем стратегию сразу, а не только после
        # следующего логона. Если она уже идёт, toggle сам ничего не испортит.
        if chk and not _strategy_busy["on"] and not _winws_cached["v"]:
            toggle_strategy(start_btn)

    autostart_action.toggled.connect(_on_autostart_toggled)
    threading.Thread(target=_check_autostart, daemon=True).start()

    menu.addSeparator()

    def _hide_all_windows():
        # Приложение живёт в трее, поэтому единственное видимое top-level окно —
        # это Network Tools (или редактор списка). QApplication.quit() НЕ закрывает
        # окна: если на момент выхода видимое окно осталось, Windows оставляет
        # «мёртвую» иконку приложения на панели задач (её видно, пока не пройдёшь
        # по ней курсором). Прячем все окна ДО синхронной остановки службы:
        # hide() не блокирует и НЕ дёргает closeEvent (где может выскочить
        # диалог «Save changes?» — он бы заморозил выход).
        try:
            for w in QApplication.topLevelWidgets():
                w.hide()
        except Exception:
            pass

    def app_restart():
        # Сначала синхронно гасим службу, потом поднимаем новый экземпляр и
        # выходим. Остановка быстрая (sc stop → taskkill winws), поэтому трей
        # и меню исчезают сразу. Драйвер НЕ трогаем (не shutdown_service!):
        # новый процесс поднимет winws на уже работающем WinDivert.
        # Не уводить service.stop_service() в фоновый поток (ИНВАРИАНТ 6).
        # Прячем popup-меню до синхронной остановки (см. app_exit).
        try:
            menu.hide()
        except Exception:
            pass
        try:
            tray.hide()
        except Exception:
            pass
        _hide_all_windows()
        # Сначала останавливаем службу, потом поднимаем новый процесс. Раньше
        # было наоборот: новый процесс видел ещё живую службу, start_service
        # с force=False пропускал старт, а старый процесс затем её гасил —
        # после Restart стратегия оставалась выключенной.
        try:
            service.stop_service()
        except Exception as e:
            logging.error(f"[app] restart stop error: {e}")
        try:
            subprocess.Popen([sys.executable] + sys.argv, creationflags=0x08000000)
        except Exception as e:
            logging.error(f"[app] restart spawn error: {e}")
        QApplication.quit()

    def app_exit():
        # Выход гасит службу + winws + драйвер WinDivert и убивает процесс
        # через os._exit — не ждёт _service_lock. Иначе при зависшем Starting
        # воркер держит лок, меню уже спрятано, а процесс остаётся живым.
        # См. ИНВАРИАНТ 12 в service.py; Restart по-прежнему зовёт stop_service.
        try:
            menu.hide()
        except Exception:
            pass
        try:
            tray.hide()
        except Exception:
            pass
        # и прячем все окна (Network Tools / редакторы): иначе их кнопка на панели
        # задач остаётся «мёртвой» иконкой после выхода (см. _hide_all_windows).
        _hide_all_windows()
        try:
            service.shutdown_service()  # сам зовёт os._exit(0)
        except Exception as e:
            logging.error(f"[app] exit shutdown error: {e}")
            os._exit(0)

    menu.addAction("  🔁 Restart", app_restart)
    menu.addSeparator()
    menu.addAction("  🚪 Exit", app_exit)

    tray.activated.connect(lambda r: menu.popup(QCursor.pos()) if r in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick) else None)
    tray.setContextMenu(menu)

    # winws может кратко пропадать при перезапуске службы (после сна/редактирования
    # списков/смены стратегии) — мгновенный флип кнопки выглядит как
    # «сам вырубился». Меняем на Off только после 3 тиков подряд без процесса.
    _absent_ticks = {"n": 0}

    def _apply_winws_state(running):
        _winws_cached["v"] = running
        if running:
            _absent_ticks["n"] = 0
        else:
            _absent_ticks["n"] += 1
            if _absent_ticks["n"] < 3:
                return
        update_start_btn(start_btn, running)

    def _probe_winws_async():
        # psutil.process_iter + tasklist (раз в 5с) ran в GUI-потоке каждые
        # 1000 мс — источник регулярных микрофризов. Опрос уходит в фон,
        # результат возвращается через тот же мост, что и Start/Stop.
        if _probe_busy["v"]:
            return
        _probe_busy["v"] = True

        def _work():
            try:
                running = tools.is_winws_running()
            except Exception:
                running = False

            def _apply():
                _probe_busy["v"] = False
                if _strategy_busy["on"]:
                    return  # пока идёт Start/Stop, кнопку не трогаем
                _apply_winws_state(running)

            _post_to_gui(_bridge, _apply)

        threading.Thread(target=_work, daemon=True).start()

    def sync_start_btn():
        # рабочий поток завершился -> финализируем ТОЛЬКО тут, в GUI-потоке
        if _strategy_busy["on"]:
            if _strategy_busy["done"]:
                _finish(_strategy_busy["running"])
            elif time.time() - _strategy_busy["since"] > 25:
                # Страховка: воркер может ждать _service_lock фонового старта
                # из main.py или зависший sc.exe. Без этого кнопка висела бы
                # на «Starting...» бесконечно (done от воркера не придёт).
                logging.error("[toggle_strategy] Start/Stop не вернулся за 25с "
                              "— снимаю Pending")
                _strategy_busy["seq"] += 1  # старый воркер больше не применяем
                _finish(False)
            else:
                _absent_ticks["n"] = 0
            return
        _probe_winws_async()

    # как только меню трея закрывается — сразу свежее состояние кнопки,
    # а не через ждать следующий тик (1с)
    menu.aboutToHide.connect(lambda: QTimer.singleShot(0, sync_start_btn))

    sync_timer = QTimer()
    sync_timer.timeout.connect(sync_start_btn)
    sync_timer.start(1000)

    _tag_timer = QTimer()
    globals()["_tag_timer"] = _tag_timer

    def _tag_tick():
        tagged = _tag_top_windows()
        if tagged:
            _tag_idle_passes["n"] = 0
            return
        _tag_idle_passes["n"] += 1
        # 5 пустых проходов (10с) подряд — все видимые окна помечены:
        # гонять ctypes-обход каждые 2с незачем; при новых окнах таймер
        # перезапускает _wake_taskbar_tagging (см. вызовы в редакторах/диалогах).
        if _tag_idle_passes["n"] >= 5:
            _tag_timer.stop()

    tag_timer = _tag_timer
    tag_timer.timeout.connect(_tag_tick)
    tag_timer.start(2000)

    logging.info("[TRAY] entering event loop")
    return app.exec_()