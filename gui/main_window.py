#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Главное окно GUI AnonShield на PyQt6
Полностью на русском языке с современным интерфейсом
"""

import sys
import os
import json
import time
import threading
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from dataclasses import dataclass
import logging

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QStackedWidget, QPushButton, QLabel, QGroupBox,
    QListWidget, QListWidgetItem, QTextEdit, QLineEdit, QComboBox,
    QCheckBox, QSlider, QProgressBar, QTabWidget, QTableWidget,
    QTableWidgetItem, QHeaderView, QSplitter, QFrame, QScrollArea,
    QSystemTrayIcon, QMenu, QMessageBox, QDialog, QDialogButtonBox,
    QFileDialog, QSpinBox, QDoubleSpinBox, QRadioButton, QButtonGroup,
    QGraphicsView, QGraphicsScene, QGraphicsDropShadowEffect
)
from PyQt6.QtCore import (
    Qt, QTimer, QThread, pyqtSignal, pyqtSlot, QPropertyAnimation,
    QEasingCurve, QPoint, QRect, QSize, QUrl, QDateTime, QSettings,
    QTranslator, QLocale, QEvent, QObject
)
from PyQt6.QtGui import (
    QIcon, QPixmap, QPainter, QColor, QPen, QBrush, QFont,
    QPalette, QLinearGradient, QRadialGradient, QConicalGradient,
    QFontDatabase, QAction, QKeySequence, QShortcut, QCursor,
    QMovie, QImage, QPainterPath, QPolygonF
)

# Импорт модулей ядра
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.route_manager import RouteManager, RouteType, RouteStatus
from core.firewall_complete import CompleteFirewallSystem, SecurityLevel, ThreatLevel

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ColorScheme:
    """Цветовая схема интерфейса"""
    # Основные цвета
    BACKGROUND = "#0a0e1a"
    SURFACE = "#151923"
    SURFACE_LIGHT = "#1e2633"
    
    # Акцентные цвета
    PRIMARY = "#00d4ff"
    PRIMARY_DARK = "#0099cc"
    SECONDARY = "#ff00ff"
    ACCENT = "#00ff88"
    
    # Статусные цвета
    SUCCESS = "#00ff88"
    WARNING = "#ffaa00"
    ERROR = "#ff3366"
    INFO = "#00aaff"
    
    # Текст
    TEXT_PRIMARY = "#ffffff"
    TEXT_SECONDARY = "#b0b8c4"
    TEXT_DISABLED = "#606874"
    
    # Градиенты
    GRADIENT_PRIMARY = ["#00d4ff", "#0099cc", "#006699"]
    GRADIENT_SUCCESS = ["#00ff88", "#00cc66", "#009944"]
    GRADIENT_DANGER = ["#ff3366", "#cc2244", "#991122"]


class AnimatedButton(QPushButton):
    """Анимированная кнопка с эффектами"""
    
    def __init__(self, text: str, icon_path: str = None, parent=None):
        super().__init__(text, parent)
        self.setObjectName("AnimatedButton")
        
        # Установка иконки
        if icon_path and Path(icon_path).exists():
            self.setIcon(QIcon(icon_path))
        
        # Эффект тени
        self.shadow = QGraphicsDropShadowEffect()
        self.shadow.setBlurRadius(20)
        self.shadow.setColor(QColor(ColorScheme.PRIMARY))
        self.shadow.setOffset(0, 0)
        self.setGraphicsEffect(self.shadow)
        
        # Анимация
        self.animation = QPropertyAnimation(self, b"geometry")
        self.animation.setDuration(200)
        self.animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        
        # Стиль
        self.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 {ColorScheme.PRIMARY},
                    stop:1 {ColorScheme.PRIMARY_DARK});
                color: {ColorScheme.TEXT_PRIMARY};
                border: none;
                border-radius: 25px;
                padding: 12px 24px;
                font-size: 14px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 {ColorScheme.ACCENT},
                    stop:1 {ColorScheme.PRIMARY});
            }}
            QPushButton:pressed {{
                background: {ColorScheme.PRIMARY_DARK};
            }}
        """)
    
    def enterEvent(self, event):
        """Анимация при наведении"""
        self.shadow.setBlurRadius(30)
        self.shadow.setColor(QColor(ColorScheme.ACCENT))
        super().enterEvent(event)
    
    def leaveEvent(self, event):
        """Анимация при уходе курсора"""
        self.shadow.setBlurRadius(20)
        self.shadow.setColor(QColor(ColorScheme.PRIMARY))
        super().leaveEvent(event)


class StatusIndicator(QWidget):
    """Индикатор статуса с анимацией"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.status = "offline"
        self.setFixedSize(150, 150)
        
        # Анимация пульсации
        self.pulse_animation = QPropertyAnimation(self, b"geometry")
        self.pulse_animation.setDuration(1000)
        self.pulse_animation.setLoopCount(-1)
        
    def paintEvent(self, event):
        """Отрисовка индикатора"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        
        # Выбор цвета по статусу
        if self.status == "connected":
            color = QColor(ColorScheme.SUCCESS)
        elif self.status == "connecting":
            color = QColor(ColorScheme.WARNING)
        else:
            color = QColor(ColorScheme.ERROR)
        
        # Внешний круг (свечение)
        glow_gradient = QRadialGradient(75, 75, 75)
        glow_gradient.setColorAt(0, QColor(color))
        glow_gradient.setColorAt(0.5, QColor(color.red(), color.green(), color.blue(), 100))
        glow_gradient.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 0))
        painter.setBrush(QBrush(glow_gradient))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(0, 0, 150, 150)
        
        # Внутренний круг
        painter.setBrush(QBrush(color))
        painter.drawEllipse(50, 50, 50, 50)
        
        # Текст статуса
        painter.setPen(QPen(QColor(ColorScheme.TEXT_PRIMARY)))
        painter.setFont(QFont("Arial", 10, QFont.Weight.Bold))
        
        status_text = {
            "connected": "ЗАЩИЩЕН",
            "connecting": "ПОДКЛЮЧЕНИЕ",
            "offline": "НЕ ЗАЩИЩЕН"
        }
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, status_text.get(self.status, ""))
    
    def setStatus(self, status: str):
        """Установка статуса"""
        self.status = status
        self.update()
        
        if status == "connecting":
            self.pulse_animation.start()
        else:
            self.pulse_animation.stop()


class RouteVisualization(QWidget):
    """Визуализация маршрута соединения"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.nodes = []
        self.setMinimumHeight(200)
        
    def paintEvent(self, event):
        """Отрисовка маршрута"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        
        if not self.nodes:
            # Нет активного маршрута
            painter.setPen(QPen(QColor(ColorScheme.TEXT_DISABLED)))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Маршрут не активен")
            return
        
        # Расчет позиций узлов
        node_width = 80
        node_height = 60
        spacing = (self.width() - node_width * len(self.nodes)) // (len(self.nodes) + 1)
        y = self.height() // 2
        
        positions = []
        for i in range(len(self.nodes)):
            x = spacing * (i + 1) + node_width * i
            positions.append((x, y))
        
        # Рисование соединений
        painter.setPen(QPen(QColor(ColorScheme.PRIMARY), 2))
        for i in range(len(positions) - 1):
            x1, y1 = positions[i]
            x2, y2 = positions[i + 1]
            
            # Стрелка
            painter.drawLine(x1 + node_width, y1 + node_height // 2,
                           x2, y2 + node_height // 2)
        
        # Рисование узлов
        for i, (node, (x, y)) in enumerate(zip(self.nodes, positions)):
            # Фон узла
            gradient = QLinearGradient(x, y, x + node_width, y + node_height)
            
            if node['status'] == 'active':
                gradient.setColorAt(0, QColor(ColorScheme.SUCCESS))
                gradient.setColorAt(1, QColor(ColorScheme.PRIMARY))
            elif node['status'] == 'connecting':
                gradient.setColorAt(0, QColor(ColorScheme.WARNING))
                gradient.setColorAt(1, QColor(ColorScheme.PRIMARY))
            else:
                gradient.setColorAt(0, QColor(ColorScheme.ERROR))
                gradient.setColorAt(1, QColor(ColorScheme.TEXT_DISABLED))
            
            painter.setBrush(QBrush(gradient))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(x, y, node_width, node_height, 10, 10)
            
            # Текст узла
            painter.setPen(QPen(QColor(ColorScheme.TEXT_PRIMARY)))
            painter.setFont(QFont("Arial", 10, QFont.Weight.Bold))
            painter.drawText(x, y, node_width, node_height,
                           Qt.AlignmentFlag.AlignCenter, node['type'])
            
            # IP/Порт
            painter.setFont(QFont("Arial", 8))
            painter.setPen(QPen(QColor(ColorScheme.TEXT_SECONDARY)))
            info = f"{node.get('ip', 'N/A')}"
            painter.drawText(x, y + node_height + 5, node_width, 20,
                           Qt.AlignmentFlag.AlignCenter, info)
    
    def updateRoute(self, nodes: List[Dict]):
        """Обновление маршрута"""
        self.nodes = nodes
        self.update()


class NetworkMapWidget(QWidget):
    """Интерактивная карта маршрутов"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(600, 400)
        
        # Создание веб-виджета для карты
        try:
            from PyQt6.QtWebEngineWidgets import QWebEngineView
            self.web_view = QWebEngineView()
            
            # HTML с картой
            self.map_html = """
            <!DOCTYPE html>
            <html>
            <head>
                <link rel="stylesheet" href="https://unpkg.com/leaflet/dist/leaflet.css" />
                <script src="https://unpkg.com/leaflet/dist/leaflet.js"></script>
                <style>
                    body { margin: 0; padding: 0; }
                    #map { height: 100vh; background: #0a0e1a; }
                </style>
            </head>
            <body>
                <div id="map"></div>
                <script>
                    var map = L.map('map').setView([51.505, -0.09], 2);
                    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                        attribution: 'AnonShield Network Map'
                    }).addTo(map);
                    
                    // Функция добавления маршрута
                    function addRoute(points) {
                        points.forEach(function(point, index) {
                            var marker = L.marker([point.lat, point.lng]).addTo(map);
                            marker.bindPopup(point.label);
                            
                            if (index > 0) {
                                var polyline = L.polyline([
                                    [points[index-1].lat, points[index-1].lng],
                                    [point.lat, point.lng]
                                ], {color: '#00d4ff', weight: 3}).addTo(map);
                            }
                        });
                    }
                </script>
            </body>
            </html>
            """
            
            self.web_view.setHtml(self.map_html)
            
            layout = QVBoxLayout()
            layout.addWidget(self.web_view)
            self.setLayout(layout)
            
        except ImportError:
            # Fallback без веб-движка
            layout = QVBoxLayout()
            label = QLabel("Карта недоступна\nУстановите PyQt6-WebEngine")
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(label)
            self.setLayout(layout)
    
    def updateMap(self, nodes: List[Dict]):
        """Обновление точек на карте"""
        # JavaScript для обновления карты
        js_code = f"addRoute({json.dumps(nodes)});"
        if hasattr(self, 'web_view'):
            self.web_view.page().runJavaScript(js_code)


class MainWindow(QMainWindow):
    """Главное окно приложения AnonShield"""
    
    def __init__(self):
        super().__init__()
        
        # Инициализация ядра
        self.route_manager = RouteManager()
        self.firewall_system = CompleteFirewallSystem()
        
        # Настройки
        self.settings = QSettings("AnonShield", "MainWindow")
        
        # Таймеры обновления
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.updateStatus)
        self.update_timer.start(1000)  # Каждую секунду
        
        # Инициализация UI
        self.initUI()
        
        # Системный трей
        self.initTrayIcon()
        
        # Загрузка настроек
        self.loadSettings()
    
    def initUI(self):
        """Инициализация интерфейса"""
        self.setWindowTitle("AnonShield - Максимальная Анонимность")
        self.setGeometry(100, 100, 1400, 900)
        
        # Установка темной темы
        self.setStyleSheet(f"""
            QMainWindow {{
                background-color: {ColorScheme.BACKGROUND};
            }}
            QWidget {{
                background-color: {ColorScheme.BACKGROUND};
                color: {ColorScheme.TEXT_PRIMARY};
                font-family: 'Segoe UI', 'Arial', sans-serif;
            }}
            QGroupBox {{
                border: 2px solid {ColorScheme.SURFACE_LIGHT};
                border-radius: 10px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: {ColorScheme.SURFACE};
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 10px;
                color: {ColorScheme.PRIMARY};
            }}
            QLabel {{
                color: {ColorScheme.TEXT_PRIMARY};
            }}
            QLineEdit, QComboBox, QSpinBox {{
                background-color: {ColorScheme.SURFACE_LIGHT};
                border: 1px solid {ColorScheme.PRIMARY};
                border-radius: 5px;
                padding: 8px;
                color: {ColorScheme.TEXT_PRIMARY};
            }}
            QTableWidget {{
                background-color: {ColorScheme.SURFACE};
                alternate-background-color: {ColorScheme.SURFACE_LIGHT};
                gridline-color: {ColorScheme.SURFACE_LIGHT};
            }}
            QScrollBar:vertical {{
                background: {ColorScheme.SURFACE};
                width: 12px;
                border-radius: 6px;
            }}
            QScrollBar::handle:vertical {{
                background: {ColorScheme.PRIMARY};
                border-radius: 6px;
                min-height: 20px;
            }}
            QTabWidget::pane {{
                border: 1px solid {ColorScheme.SURFACE_LIGHT};
                background-color: {ColorScheme.SURFACE};
            }}
            QTabBar::tab {{
                background-color: {ColorScheme.SURFACE};
                padding: 10px 20px;
                margin-right: 2px;
            }}
            QTabBar::tab:selected {{
                background-color: {ColorScheme.PRIMARY};
                color: {ColorScheme.BACKGROUND};
            }}
        """)
        
        # Центральный виджет
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Главный layout
        main_layout = QVBoxLayout()
        central_widget.setLayout(main_layout)
        
        # Верхняя панель
        self.createTopPanel(main_layout)
        
        # Центральная область с табами
        self.createCentralTabs(main_layout)
        
        # Нижняя панель статуса
        self.createStatusBar()
        
        # Меню
        self.createMenuBar()
        
        # Тулбар
        self.createToolBar()
    
    def createTopPanel(self, parent_layout):
        """Создание верхней панели управления"""
        panel = QWidget()
        panel.setMaximumHeight(250)
        layout = QHBoxLayout()
        panel.setLayout(layout)
        
        # Левая часть - Статус
        status_group = QGroupBox("СТАТУС ЗАЩИТЫ")
        status_layout = QVBoxLayout()
        
        self.status_indicator = StatusIndicator()
        status_layout.addWidget(self.status_indicator, alignment=Qt.AlignmentFlag.AlignCenter)
        
        self.ip_label = QLabel("IP: Неизвестно")
        self.ip_label.setFont(QFont("Consolas", 12))
        status_layout.addWidget(self.ip_label, alignment=Qt.AlignmentFlag.AlignCenter)
        
        self.location_label = QLabel("Локация: Неизвестно")
        status_layout.addWidget(self.location_label, alignment=Qt.AlignmentFlag.AlignCenter)
        
        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        
        # Центр - Управление
        control_group = QGroupBox("УПРАВЛЕНИЕ")
        control_layout = QGridLayout()
        
        # Главная кнопка подключения
        self.connect_button = AnimatedButton("ПОДКЛЮЧИТЬ")
        self.connect_button.clicked.connect(self.toggleConnection)
        control_layout.addWidget(self.connect_button, 0, 0, 1, 2)
        
        # Уровень безопасности
        security_label = QLabel("Уровень безопасности:")
        control_layout.addWidget(security_label, 1, 0)
        
        self.security_combo = QComboBox()
        self.security_combo.addItems([
            "Минимальный",
            "Стандартный",
            "Расширенный",
            "Высокий",
            "Максимальный",
            "Параноидальный",
            "Невидимка"
        ])
        self.security_combo.setCurrentIndex(1)
        self.security_combo.currentIndexChanged.connect(self.changeSecurityLevel)
        control_layout.addWidget(self.security_combo, 1, 1)
        
        # Профиль маршрута
        profile_label = QLabel("Профиль:")
        control_layout.addWidget(profile_label, 2, 0)
        
        self.profile_combo = QComboBox()
        self.profile_combo.addItems([
            "Максимальная анонимность",
            "Максимальная скорость",
            "Только Tor",
            "Только VPN",
            "Пользовательский"
        ])
        self.profile_combo.currentIndexChanged.connect(self.changeProfile)
        control_layout.addWidget(self.profile_combo, 2, 1)
        
        control_group.setLayout(control_layout)
        layout.addWidget(control_group)
        
        # Правая часть - Быстрые действия
        actions_group = QGroupBox("БЫСТРЫЕ ДЕЙСТВИЯ")
        actions_layout = QVBoxLayout()
        
        self.killswitch_btn = QPushButton("🛡️ KillSwitch")
        self.killswitch_btn.clicked.connect(self.toggleKillSwitch)
        actions_layout.addWidget(self.killswitch_btn)
        
        self.new_identity_btn = QPushButton("🔄 Новая личность")
        self.new_identity_btn.clicked.connect(self.newIdentity)
        actions_layout.addWidget(self.new_identity_btn)
        
        self.panic_btn = QPushButton("🚨 ПАНИКА")
        self.panic_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {ColorScheme.ERROR};
                color: white;
                font-weight: bold;
                padding: 10px;
                border-radius: 5px;
            }}
            QPushButton:hover {{
                background-color: #ff0000;
            }}
        """)
        self.panic_btn.clicked.connect(self.panicMode)
        actions_layout.addWidget(self.panic_btn)
        
        actions_group.setLayout(actions_layout)
        layout.addWidget(actions_group)
        
        parent_layout.addWidget(panel)
    
    def createCentralTabs(self, parent_layout):
        """Создание центральной области с табами"""
        self.tabs = QTabWidget()
        
        # Вкладка маршрута
        route_tab = QWidget()
        route_layout = QVBoxLayout()
        
        # Визуализация маршрута
        self.route_viz = RouteVisualization()
        route_layout.addWidget(self.route_viz)
        
        # Таблица узлов
        self.nodes_table = QTableWidget()
        self.nodes_table.setColumnCount(5)
        self.nodes_table.setHorizontalHeaderLabels([
            "Тип", "Статус", "IP/Хост", "Порт", "Задержка"
        ])
        self.nodes_table.horizontalHeader().setStretchLastSection(True)
        route_layout.addWidget(self.nodes_table)
        
        route_tab.setLayout(route_layout)
        self.tabs.addTab(route_tab, "📡 Маршрут")
        
        # Вкладка карты
        self.map_widget = NetworkMapWidget()
        self.tabs.addTab(self.map_widget, "🗺️ Карта")
        
        # Вкладка мониторинга
        monitor_tab = self.createMonitorTab()
        self.tabs.addTab(monitor_tab, "📊 Мониторинг")
        
        # Вкладка безопасности
        security_tab = self.createSecurityTab()
        self.tabs.addTab(security_tab, "🔒 Безопасность")
        
        # Вкладка настроек
        settings_tab = self.createSettingsTab()
        self.tabs.addTab(settings_tab, "⚙️ Настройки")
        
        # Вкладка логов
        logs_tab = self.createLogsTab()
        self.tabs.addTab(logs_tab, "📝 Логи")
        
        parent_layout.addWidget(self.tabs)
    
    def createMonitorTab(self):
        """Создание вкладки мониторинга"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Статистика
        stats_group = QGroupBox("Статистика")
        stats_layout = QGridLayout()
        
        self.stats_labels = {}
        stats = [
            ("upload", "Отправлено:"),
            ("download", "Получено:"),
            ("connections", "Соединений:"),
            ("blocked", "Заблокировано:"),
            ("uptime", "Время работы:")
        ]
        
        for i, (key, label) in enumerate(stats):
            label_widget = QLabel(label)
            value_widget = QLabel("0")
            value_widget.setFont(QFont("Consolas", 11))
            self.stats_labels[key] = value_widget
            
            stats_layout.addWidget(label_widget, i, 0)
            stats_layout.addWidget(value_widget, i, 1)
        
        stats_group.setLayout(stats_layout)
        layout.addWidget(stats_group)
        
        # График трафика (заглушка)
        traffic_group = QGroupBox("Трафик")
        traffic_layout = QVBoxLayout()
        
        self.traffic_plot = QLabel("График трафика")
        self.traffic_plot.setMinimumHeight(200)
        self.traffic_plot.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.traffic_plot.setStyleSheet(f"""
            QLabel {{
                background-color: {ColorScheme.SURFACE};
                border: 1px solid {ColorScheme.SURFACE_LIGHT};
                border-radius: 5px;
            }}
        """)
        traffic_layout.addWidget(self.traffic_plot)
        
        traffic_group.setLayout(traffic_layout)
        layout.addWidget(traffic_group)
        
        # Активные соединения
        connections_group = QGroupBox("Активные соединения")
        connections_layout = QVBoxLayout()
        
        self.connections_table = QTableWidget()
        self.connections_table.setColumnCount(4)
        self.connections_table.setHorizontalHeaderLabels([
            "Протокол", "Локальный", "Удаленный", "Статус"
        ])
        connections_layout.addWidget(self.connections_table)
        
        connections_group.setLayout(connections_layout)
        layout.addWidget(connections_group)
        
        widget.setLayout(layout)
        return widget
    
    def createSecurityTab(self):
        """Создание вкладки безопасности"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Проверки безопасности
        checks_group = QGroupBox("Проверки безопасности")
        checks_layout = QVBoxLayout()
        
        self.security_checks = {}
        checks = [
            ("dns_leak", "DNS утечки"),
            ("webrtc_leak", "WebRTC утечки"),
            ("ipv6_leak", "IPv6 утечки"),
            ("fingerprint", "Фингерпринт браузера"),
            ("mitm", "MITM атаки")
        ]
        
        for key, label in checks:
            check_widget = QCheckBox(label)
            check_widget.setEnabled(False)
            self.security_checks[key] = check_widget
            checks_layout.addWidget(check_widget)
        
        test_button = QPushButton("Запустить проверку")
        test_button.clicked.connect(self.runSecurityTests)
        checks_layout.addWidget(test_button)
        
        checks_group.setLayout(checks_layout)
        layout.addWidget(checks_group)
        
        # Защитные функции
        features_group = QGroupBox("Защитные функции")
        features_layout = QVBoxLayout()
        
        self.protection_features = {}
        features = [
            ("killswitch", "KillSwitch", self.toggleKillSwitch),
            ("dns_protection", "Защита DNS", self.toggleDNSProtection),
            ("anti_fingerprint", "Анти-фингерпринт", None),
            ("decoy_traffic", "Ложный трафик", None),
            ("mac_spoof", "Смена MAC", None)
        ]
        
        for key, label, handler in features:
            checkbox = QCheckBox(label)
            if handler:
                checkbox.toggled.connect(handler)
            self.protection_features[key] = checkbox
            features_layout.addWidget(checkbox)
        
        features_group.setLayout(features_layout)
        layout.addWidget(features_group)
        
        # События безопасности
        events_group = QGroupBox("События безопасности")
        events_layout = QVBoxLayout()
        
        self.security_events = QListWidget()
        events_layout.addWidget(self.security_events)
        
        events_group.setLayout(events_layout)
        layout.addWidget(events_group)
        
        widget.setLayout(layout)
        return widget
    
    def createSettingsTab(self):
        """Создание вкладки настроек"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Сетевые настройки
        network_group = QGroupBox("Сетевые настройки")
        network_layout = QGridLayout()
        
        # DNS серверы
        dns_label = QLabel("DNS серверы:")
        network_layout.addWidget(dns_label, 0, 0)
        
        self.dns_edit = QLineEdit("1.1.1.1, 9.9.9.9")
        network_layout.addWidget(self.dns_edit, 0, 1)
        
        # Прокси
        proxy_label = QLabel("HTTP прокси:")
        network_layout.addWidget(proxy_label, 1, 0)
        
        self.proxy_edit = QLineEdit()
        network_layout.addWidget(self.proxy_edit, 1, 1)
        
        # Порты
        ports_label = QLabel("Порты Tor:")
        network_layout.addWidget(ports_label, 2, 0)
        
        self.ports_edit = QLineEdit("9050, 9051")
        network_layout.addWidget(self.ports_edit, 2, 1)
        
        network_group.setLayout(network_layout)
        layout.addWidget(network_group)
        
        # Настройки приватности
        privacy_group = QGroupBox("Приватность")
        privacy_layout = QVBoxLayout()
        
        self.privacy_options = {}
        options = [
            ("auto_clear_logs", "Автоочистка логов"),
            ("disable_ipv6", "Отключить IPv6"),
            ("block_webrtc", "Блокировать WebRTC"),
            ("randomize_mac", "Случайный MAC при запуске"),
            ("use_dnscrypt", "Использовать DNSCrypt")
        ]
        
        for key, label in options:
            checkbox = QCheckBox(label)
            self.privacy_options[key] = checkbox
            privacy_layout.addWidget(checkbox)
        
        privacy_group.setLayout(privacy_layout)
        layout.addWidget(privacy_group)
        
        # Автозапуск
        autostart_group = QGroupBox("Автозапуск")
        autostart_layout = QVBoxLayout()
        
        self.autostart_check = QCheckBox("Запускать при старте системы")
        autostart_layout.addWidget(self.autostart_check)
        
        self.autoconnect_check = QCheckBox("Автоматически подключаться")
        autostart_layout.addWidget(self.autoconnect_check)
        
        self.minimize_check = QCheckBox("Сворачивать в трей")
        autostart_layout.addWidget(self.minimize_check)
        
        autostart_group.setLayout(autostart_layout)
        layout.addWidget(autostart_group)
        
        # Кнопки сохранения
        buttons_layout = QHBoxLayout()
        
        save_button = QPushButton("Сохранить")
        save_button.clicked.connect(self.saveSettings)
        buttons_layout.addWidget(save_button)
        
        reset_button = QPushButton("Сброс")
        reset_button.clicked.connect(self.resetSettings)
        buttons_layout.addWidget(reset_button)
        
        layout.addLayout(buttons_layout)
        
        widget.setLayout(layout)
        return widget
    
    def createLogsTab(self):
        """Создание вкладки логов"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Фильтры логов
        filter_layout = QHBoxLayout()
        
        filter_layout.addWidget(QLabel("Уровень:"))
        
        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["Все", "Инфо", "Предупреждения", "Ошибки"])
        self.log_level_combo.currentIndexChanged.connect(self.filterLogs)
        filter_layout.addWidget(self.log_level_combo)
        
        filter_layout.addWidget(QLabel("Поиск:"))
        
        self.log_search = QLineEdit()
        self.log_search.textChanged.connect(self.searchLogs)
        filter_layout.addWidget(self.log_search)
        
        clear_button = QPushButton("Очистить")
        clear_button.clicked.connect(self.clearLogs)
        filter_layout.addWidget(clear_button)
        
        filter_layout.addStretch()
        layout.addLayout(filter_layout)
        
        # Область логов
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFont(QFont("Consolas", 9))
        layout.addWidget(self.log_text)
        
        widget.setLayout(layout)
        return widget
    
    def createMenuBar(self):
        """Создание меню"""
        menubar = self.menuBar()
        
        # Меню Файл
        file_menu = menubar.addMenu("Файл")
        
        connect_action = QAction("Подключить", self)
        connect_action.setShortcut("Ctrl+C")
        connect_action.triggered.connect(self.toggleConnection)
        file_menu.addAction(connect_action)
        
        file_menu.addSeparator()
        
        export_action = QAction("Экспорт конфигурации", self)
        export_action.triggered.connect(self.exportConfig)
        file_menu.addAction(export_action)
        
        import_action = QAction("Импорт конфигурации", self)
        import_action.triggered.connect(self.importConfig)
        file_menu.addAction(import_action)
        
        file_menu.addSeparator()
        
        exit_action = QAction("Выход", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # Меню Инструменты
        tools_menu = menubar.addMenu("Инструменты")
        
        test_action = QAction("Тест анонимности", self)
        test_action.triggered.connect(self.runAnonymityTest)
        tools_menu.addAction(test_action)
        
        clean_action = QAction("Очистка системы", self)
        clean_action.triggered.connect(self.systemCleanup)
        tools_menu.addAction(clean_action)
        
        # Меню Помощь
        help_menu = menubar.addMenu("Помощь")
        
        about_action = QAction("О программе", self)
        about_action.triggered.connect(self.showAbout)
        help_menu.addAction(about_action)
    
    def createToolBar(self):
        """Создание панели инструментов"""
        toolbar = self.addToolBar("Главная")
        toolbar.setMovable(False)
        
        # Кнопки на тулбаре
        connect_action = toolbar.addAction("🔌 Подключить")
        connect_action.triggered.connect(self.toggleConnection)
        
        toolbar.addSeparator()
        
        identity_action = toolbar.addAction("🔄 Новая личность")
        identity_action.triggered.connect(self.newIdentity)
        
        map_action = toolbar.addAction("🗺️ Карта")
        map_action.triggered.connect(lambda: self.tabs.setCurrentIndex(1))
        
        toolbar.addSeparator()
        
        panic_action = toolbar.addAction("🚨 ПАНИКА")
        panic_action.triggered.connect(self.panicMode)
    
    def createStatusBar(self):
        """Создание статусной строки"""
        self.status_bar = self.statusBar()
        
        # Постоянные виджеты в статусной строке
        self.status_label = QLabel("Отключено")
        self.status_bar.addPermanentWidget(self.status_label)
        
        self.speed_label = QLabel("↓ 0 KB/s ↑ 0 KB/s")
        self.status_bar.addPermanentWidget(self.speed_label)
        
        self.time_label = QLabel("00:00:00")
        self.status_bar.addPermanentWidget(self.time_label)
    
    def initTrayIcon(self):
        """Инициализация иконки в трее"""
        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setToolTip("AnonShield")
        
        # Меню трея
        tray_menu = QMenu()
        
        show_action = tray_menu.addAction("Показать")
        show_action.triggered.connect(self.show)
        
        tray_menu.addSeparator()
        
        connect_action = tray_menu.addAction("Подключить")
        connect_action.triggered.connect(self.toggleConnection)
        
        tray_menu.addSeparator()
        
        exit_action = tray_menu.addAction("Выход")
        exit_action.triggered.connect(self.close)
        
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self.trayIconActivated)
        
        # Установка иконки (заглушка)
        self.tray_icon.setIcon(self.style().standardIcon(self.style().StandardPixmap.SP_ComputerIcon))
        self.tray_icon.show()
    
    def trayIconActivated(self, reason):
        """Обработка клика по иконке в трее"""
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self.show()
    
    # === ОБРАБОТЧИКИ СОБЫТИЙ ===
    
    def toggleConnection(self):
        """Переключение соединения"""
        if self.connect_button.text() == "ПОДКЛЮЧИТЬ":
            self.connect()
        else:
            self.disconnect()
    
    def connect(self):
        """Подключение"""
        self.connect_button.setText("ОТКЛЮЧИТЬ")
        self.status_indicator.setStatus("connecting")
        
        # Запуск в отдельном потоке
        threading.Thread(target=self._connect_thread, daemon=True).start()
    
    def _connect_thread(self):
        """Поток подключения"""
        try:
            # Построение цепочки
            profile = self.profile_combo.currentText()
            
            if profile == "Максимальная анонимность":
                chain = self.route_manager.build_chain("max_anon")
            elif profile == "Максимальная скорость":
                chain = self.route_manager.build_chain("max_speed")
            elif profile == "Только Tor":
                chain = self.route_manager.build_chain("tor_only")
            else:
                chain = self.route_manager.build_chain("standard")
            
            # Запуск цепочки
            if self.route_manager.start_chain(chain):
                self.status_indicator.setStatus("connected")
                self.showNotification("Подключено", "Защищенное соединение установлено")
            else:
                self.status_indicator.setStatus("offline")
                self.showNotification("Ошибка", "Не удалось установить соединение", error=True)
                
        except Exception as e:
            logger.error(f"Ошибка подключения: {e}")
            self.status_indicator.setStatus("offline")
    
    def disconnect(self):
        """Отключение"""
        self.connect_button.setText("ПОДКЛЮЧИТЬ")
        self.status_indicator.setStatus("offline")
        
        # Остановка цепочки
        self.route_manager.stop_chain()
        
        self.showNotification("Отключено", "Соединение разорвано")
    
    def changeSecurityLevel(self, index):
        """Изменение уровня безопасности"""
        levels = [
            SecurityLevel.MINIMAL,
            SecurityLevel.STANDARD,
            SecurityLevel.ENHANCED,
            SecurityLevel.HIGH,
            SecurityLevel.MAXIMUM,
            SecurityLevel.PARANOID,
            SecurityLevel.STEALTH
        ]
        
        level = levels[index]
        self.firewall_system.set_security_level(level)
        
        self.showNotification("Уровень безопасности", f"Установлен: {level.name}")
    
    def changeProfile(self, index):
        """Изменение профиля маршрута"""
        # Обновление конфигурации маршрута
        pass
    
    def toggleKillSwitch(self):
        """Переключение KillSwitch"""
        if self.firewall_system.killswitch.enabled:
            self.firewall_system.killswitch.disable()
            self.showNotification("KillSwitch", "Отключен")
        else:
            self.firewall_system.killswitch.enable()
            self.showNotification("KillSwitch", "Включен")
    
    def toggleDNSProtection(self):
        """Переключение защиты DNS"""
        if self.firewall_system.dns_protection.enabled:
            self.firewall_system.dns_protection.disable()
        else:
            self.firewall_system.dns_protection.enable()
    
    def newIdentity(self):
        """Новая личность"""
        reply = QMessageBox.question(
            self,
            "Новая личность",
            "Это прервет все текущие соединения. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            # Ротация цепочки
            self.route_manager.rotate_chain()
            self.showNotification("Новая личность", "Личность изменена")
    
    def panicMode(self):
        """Режим паники"""
        reply = QMessageBox.critical(
            self,
            "РЕЖИМ ПАНИКИ",
            "ЭТО УНИЧТОЖИТ ВСЕ ДАННЫЕ И ЗАБЛОКИРУЕТ СИСТЕМУ!\nВы уверены?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.firewall_system.emergency_shutdown()
            QApplication.quit()
    
    def runSecurityTests(self):
        """Запуск тестов безопасности"""
        # Запуск диагностики
        threading.Thread(target=self._security_test_thread, daemon=True).start()
    
    def _security_test_thread(self):
        """Поток тестирования безопасности"""
        results = self.firewall_system.run_diagnostics()
        
        # Обновление UI
        for key, value in results['checks'].items():
            if key in self.security_checks:
                self.security_checks[key].setChecked(not bool(value))
    
    def runAnonymityTest(self):
        """Тест анонимности"""
        test_results = self.route_manager.test_anonymity()
        
        msg = f"""
        Результаты теста анонимности:
        
        IP утечки: {'Обнаружены!' if test_results['ip_leak'] else 'Не обнаружены'}
        DNS утечки: {'Обнаружены!' if test_results['dns_leak'] else 'Не обнаружены'}
        WebRTC утечки: {'Обнаружены!' if test_results['webrtc_leak'] else 'Не обнаружены'}
        Tor работает: {'Да' if test_results['tor_check'] else 'Нет'}
        
        Текущий IP: {test_results.get('current_ip', 'Неизвестно')}
        """
        
        QMessageBox.information(self, "Тест анонимности", msg)
    
    def systemCleanup(self):
        """Очистка системы"""
        reply = QMessageBox.question(
            self,
            "Очистка системы",
            "Очистить логи, кэш и временные файлы?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.firewall_system.anti_forensics.clear_system_logs()
            self.showNotification("Очистка", "Система очищена")
    
    def exportConfig(self):
        """Экспорт конфигурации"""
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт конфигурации",
            "anonshield_config.yaml",
            "YAML Files (*.yaml)"
        )
        
        if filename:
            self.firewall_system.export_config(filename)
            self.showNotification("Экспорт", f"Конфигурация сохранена в {filename}")
    
    def importConfig(self):
        """Импорт конфигурации"""
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт конфигурации",
            "",
            "YAML Files (*.yaml)"
        )
        
        if filename:
            self.firewall_system.import_config(filename)
            self.showNotification("Импорт", "Конфигурация загружена")
    
    def updateStatus(self):
        """Обновление статуса (вызывается таймером)"""
        try:
            # Получение статуса
            chain_status = self.route_manager.get_chain_status()
            firewall_status = self.firewall_system.get_status()
            
            # Обновление IP
            current_ip = chain_status.get('current_ip', 'Неизвестно')
            self.ip_label.setText(f"IP: {current_ip}")
            
            # Обновление таблицы узлов
            self.updateNodesTable(chain_status.get('nodes', []))
            
            # Обновление визуализации маршрута
            self.route_viz.updateRoute(chain_status.get('nodes', []))
            
            # Обновление статистики
            self.updateStatistics(firewall_status.get('statistics', {}))
            
            # Обновление времени работы
            uptime = firewall_status.get('uptime', 0)
            hours = int(uptime)
            minutes = int((uptime - hours) * 60)
            seconds = int(((uptime - hours) * 60 - minutes) * 60)
            self.time_label.setText(f"{hours:02d}:{minutes:02d}:{seconds:02d}")
            
        except Exception as e:
            logger.error(f"Ошибка обновления статуса: {e}")
    
    def updateNodesTable(self, nodes):
        """Обновление таблицы узлов"""
        self.nodes_table.setRowCount(len(nodes))
        
        for i, node in enumerate(nodes):
            self.nodes_table.setItem(i, 0, QTableWidgetItem(node.get('type', '')))
            self.nodes_table.setItem(i, 1, QTableWidgetItem(node.get('status', '')))
            self.nodes_table.setItem(i, 2, QTableWidgetItem(str(node.get('ip', 'N/A'))))
            self.nodes_table.setItem(i, 3, QTableWidgetItem(str(node.get('port', 'N/A'))))
            self.nodes_table.setItem(i, 4, QTableWidgetItem('N/A'))
    
    def updateStatistics(self, stats):
        """Обновление статистики"""
        self.stats_labels['upload'].setText(f"{stats.get('bytes_sent', 0) / 1024:.2f} KB")
        self.stats_labels['download'].setText(f"{stats.get('bytes_received', 0) / 1024:.2f} KB")
        self.stats_labels['connections'].setText(str(stats.get('connections_total', 0)))
        self.stats_labels['blocked'].setText(str(stats.get('threats_blocked', 0)))
        self.stats_labels['uptime'].setText(f"{stats.get('uptime_hours', 0):.1f} ч")
    
    def filterLogs(self):
        """Фильтрация логов"""
        # TODO: Реализовать фильтрацию
        pass
    
    def searchLogs(self):
        """Поиск в логах"""
        # TODO: Реализовать поиск
        pass
    
    def clearLogs(self):
        """Очистка логов"""
        self.log_text.clear()
    
    def showNotification(self, title, message, error=False):
        """Показ уведомления"""
        if error:
            icon = QSystemTrayIcon.MessageIcon.Critical
        else:
            icon = QSystemTrayIcon.MessageIcon.Information
        
        self.tray_icon.showMessage(title, message, icon, 3000)
    
    def showAbout(self):
        """О программе"""
        QMessageBox.about(
            self,
            "О программе",
            """<h2>AnonShield v1.0</h2>
            <p>Система максимальной анонимности и безопасности</p>
            <p>Возможности:</p>
            <ul>
            <li>Многослойная маршрутизация</li>
            <li>Защита от утечек</li>
            <li>AI мониторинг</li>
            <li>Квантовая устойчивость</li>
            </ul>
            <p>© 2024 AnonShield Team</p>"""
        )
    
    def saveSettings(self):
        """Сохранение настроек"""
        # Сохранение в QSettings
        self.settings.setValue("dns_servers", self.dns_edit.text())
        self.settings.setValue("proxy", self.proxy_edit.text())
        
        for key, checkbox in self.privacy_options.items():
            self.settings.setValue(f"privacy/{key}", checkbox.isChecked())
        
        self.showNotification("Настройки", "Сохранено")
    
    def loadSettings(self):
        """Загрузка настроек"""
        # Загрузка из QSettings
        dns = self.settings.value("dns_servers", "1.1.1.1, 9.9.9.9")
        self.dns_edit.setText(dns)
        
        proxy = self.settings.value("proxy", "")
        self.proxy_edit.setText(proxy)
        
        for key, checkbox in self.privacy_options.items():
            value = self.settings.value(f"privacy/{key}", False, type=bool)
            checkbox.setChecked(value)
    
    def resetSettings(self):
        """Сброс настроек"""
        reply = QMessageBox.question(
            self,
            "Сброс настроек",
            "Вернуть настройки по умолчанию?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.settings.clear()
            self.loadSettings()
    
    def closeEvent(self, event):
        """Обработка закрытия окна"""
        if self.minimize_check.isChecked():
            event.ignore()
            self.hide()
            self.tray_icon.showMessage(
                "AnonShield",
                "Программа свернута в трей",
                QSystemTrayIcon.MessageIcon.Information,
                2000
            )
        else:
            reply = QMessageBox.question(
                self,
                "Выход",
                "Вы уверены что хотите выйти?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            
            if reply == QMessageBox.StandardButton.Yes:
                # Отключение соединения
                if self.connect_button.text() == "ОТКЛЮЧИТЬ":
                    self.disconnect()
                
                # Остановка системы
                self.firewall_system.stop()
                
                event.accept()
            else:
                event.ignore()


def main():
    """Главная функция"""
    app = QApplication(sys.argv)
    app.setApplicationName("AnonShield")
    app.setOrganizationName("AnonShield")
    
    # Установка иконки приложения
    app.setWindowIcon(QIcon("assets/icon.png"))
    
    # Создание и показ главного окна
    window = MainWindow()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
