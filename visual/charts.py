#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Модуль визуализации данных для AnonShield
Графики, диаграммы и визуальная аналитика
"""

import sys
import json
import random
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime, timedelta
from collections import deque, defaultdict
import numpy as np

# PyQt6 импорты
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QSlider, QGroupBox, QGridLayout, QTabWidget,
    QTableWidget, QTableWidgetItem, QHeaderView, QSplitter,
    QFrame, QSizePolicy, QCheckBox, QSpinBox
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QThread, pyqtSlot, QPointF, QRectF
from PyQt6.QtGui import QPainter, QColor, QPen, QBrush, QFont, QLinearGradient, QPainterPath, QPolygonF

# Попытка импорта pyqtgraph для продвинутых графиков
try:
    import pyqtgraph as pg
    pg.setConfigOptions(antialias=True)
    PYQTGRAPH_AVAILABLE = True
except ImportError:
    PYQTGRAPH_AVAILABLE = False
    logging.warning("pyqtgraph не установлен. Будут использоваться базовые графики")

logger = logging.getLogger(__name__)


class ColorScheme:
    """Цветовая схема для графиков"""
    BACKGROUND = "#0a0e1a"
    GRID = "#1e2633"
    TEXT = "#b0b8c4"
    
    # Цвета для линий
    PRIMARY = "#00d4ff"
    SECONDARY = "#ff00ff"
    SUCCESS = "#00ff88"
    WARNING = "#ffaa00"
    ERROR = "#ff3366"
    
    # Градиенты
    GRADIENT_BLUE = ["#001122", "#003366", "#0066aa", "#00aaff"]
    GRADIENT_GREEN = ["#002211", "#004422", "#008844", "#00ff88"]
    GRADIENT_RED = ["#220011", "#440022", "#880044", "#ff3366"]
    
    # Цвета для серий данных
    SERIES_COLORS = [
        "#00d4ff", "#ff00ff", "#00ff88", "#ffaa00",
        "#ff3366", "#6666ff", "#ffff00", "#00ffff"
    ]


class BaseChart(QWidget):
    """Базовый класс для всех графиков"""
    
    def __init__(self, title: str = "", parent=None):
        super().__init__(parent)
        self.title = title
        self.data = []
        self.margin = 40
        self.grid_enabled = True
        self.legend_enabled = True
        
        self.setMinimumHeight(200)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        
        # Настройка фона
        self.setStyleSheet(f"background-color: {ColorScheme.BACKGROUND};")
    
    def paintEvent(self, event):
        """Отрисовка графика"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        
        # Фон
        painter.fillRect(self.rect(), QColor(ColorScheme.BACKGROUND))
        
        # Заголовок
        if self.title:
            self.draw_title(painter)
        
        # Сетка
        if self.grid_enabled:
            self.draw_grid(painter)
        
        # Оси
        self.draw_axes(painter)
        
        # Данные
        self.draw_data(painter)
        
        # Легенда
        if self.legend_enabled:
            self.draw_legend(painter)
    
    def draw_title(self, painter: QPainter):
        """Отрисовка заголовка"""
        painter.setPen(QPen(QColor(ColorScheme.TEXT)))
        painter.setFont(QFont("Arial", 12, QFont.Weight.Bold))
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter, self.title)
    
    def draw_grid(self, painter: QPainter):
        """Отрисовка сетки"""
        painter.setPen(QPen(QColor(ColorScheme.GRID), 0.5, Qt.PenStyle.DotLine))
        
        # Вертикальные линии
        chart_rect = self.get_chart_rect()
        step_x = chart_rect.width() / 10
        for i in range(11):
            x = chart_rect.left() + i * step_x
            painter.drawLine(x, chart_rect.top(), x, chart_rect.bottom())
        
        # Горизонтальные линии
        step_y = chart_rect.height() / 10
        for i in range(11):
            y = chart_rect.top() + i * step_y
            painter.drawLine(chart_rect.left(), y, chart_rect.right(), y)
    
    def draw_axes(self, painter: QPainter):
        """Отрисовка осей"""
        painter.setPen(QPen(QColor(ColorScheme.TEXT), 2))
        
        chart_rect = self.get_chart_rect()
        
        # Ось X
        painter.drawLine(chart_rect.left(), chart_rect.bottom(),
                        chart_rect.right(), chart_rect.bottom())
        
        # Ось Y
        painter.drawLine(chart_rect.left(), chart_rect.top(),
                        chart_rect.left(), chart_rect.bottom())
    
    def draw_data(self, painter: QPainter):
        """Отрисовка данных - переопределяется в наследниках"""
        pass
    
    def draw_legend(self, painter: QPainter):
        """Отрисовка легенды"""
        pass
    
    def get_chart_rect(self) -> QRectF:
        """Получение области графика"""
        return QRectF(
            self.margin,
            self.margin,
            self.width() - 2 * self.margin,
            self.height() - 2 * self.margin
        )
    
    def set_data(self, data: List):
        """Установка данных"""
        self.data = data
        self.update()


class LineChart(BaseChart):
    """Линейный график"""
    
    def __init__(self, title: str = "Line Chart", parent=None):
        super().__init__(title, parent)
        self.series = {}  # {name: [(x, y), ...]}
        self.x_range = (0, 100)
        self.y_range = (0, 100)
        self.smooth = True
    
    def add_series(self, name: str, data: List[Tuple[float, float]], color: str = None):
        """Добавление серии данных"""
        if color is None:
            color = ColorScheme.SERIES_COLORS[len(self.series) % len(ColorScheme.SERIES_COLORS)]
        
        self.series[name] = {
            'data': data,
            'color': color
        }
        
        # Обновление диапазонов
        if data:
            x_values = [x for x, y in data]
            y_values = [y for x, y in data]
            
            self.x_range = (
                min(self.x_range[0], min(x_values)),
                max(self.x_range[1], max(x_values))
            )
            self.y_range = (
                min(self.y_range[0], min(y_values)),
                max(self.y_range[1], max(y_values))
            )
        
        self.update()
    
    def draw_data(self, painter: QPainter):
        """Отрисовка линий"""
        chart_rect = self.get_chart_rect()
        
        for name, series_data in self.series.items():
            data = series_data['data']
            color = series_data['color']
            
            if not data:
                continue
            
            # Преобразование координат
            points = []
            for x, y in data:
                px = self._map_x(x, chart_rect)
                py = self._map_y(y, chart_rect)
                points.append(QPointF(px, py))
            
            # Отрисовка линии
            painter.setPen(QPen(QColor(color), 2))
            
            if self.smooth and len(points) > 2:
                # Сглаженная кривая
                path = QPainterPath()
                path.moveTo(points[0])
                
                for i in range(1, len(points)):
                    # Кривая Безье
                    p1 = points[i - 1]
                    p2 = points[i]
                    
                    cx = (p1.x() + p2.x()) / 2
                    
                    path.quadTo(p1.x(), p1.y(), cx, (p1.y() + p2.y()) / 2)
                    path.quadTo(cx, (p1.y() + p2.y()) / 2, p2.x(), p2.y())
                
                painter.drawPath(path)
            else:
                # Прямые линии
                for i in range(len(points) - 1):
                    painter.drawLine(points[i], points[i + 1])
            
            # Точки
            painter.setBrush(QBrush(QColor(color)))
            for point in points:
                painter.drawEllipse(point, 3, 3)
    
    def draw_legend(self, painter: QPainter):
        """Отрисовка легенды"""
        if not self.series:
            return
        
        painter.setFont(QFont("Arial", 9))
        
        x = self.width() - 150
        y = self.margin + 20
        
        for name, series_data in self.series.items():
            color = series_data['color']
            
            # Цветной квадрат
            painter.fillRect(x, y, 10, 10, QColor(color))
            
            # Название
            painter.setPen(QPen(QColor(ColorScheme.TEXT)))
            painter.drawText(x + 15, y + 10, name)
            
            y += 20
    
    def _map_x(self, x: float, rect: QRectF) -> float:
        """Преобразование X координаты"""
        if self.x_range[1] == self.x_range[0]:
            return rect.left()
        
        ratio = (x - self.x_range[0]) / (self.x_range[1] - self.x_range[0])
        return rect.left() + ratio * rect.width()
    
    def _map_y(self, y: float, rect: QRectF) -> float:
        """Преобразование Y координаты"""
        if self.y_range[1] == self.y_range[0]:
            return rect.bottom()
        
        ratio = (y - self.y_range[0]) / (self.y_range[1] - self.y_range[0])
        return rect.bottom() - ratio * rect.height()


class BarChart(BaseChart):
    """Столбчатая диаграмма"""
    
    def __init__(self, title: str = "Bar Chart", parent=None):
        super().__init__(title, parent)
        self.categories = []
        self.values = []
        self.colors = []
        self.show_values = True
    
    def set_data(self, categories: List[str], values: List[float], colors: List[str] = None):
        """Установка данных"""
        self.categories = categories
        self.values = values
        
        if colors:
            self.colors = colors
        else:
            self.colors = [ColorScheme.SERIES_COLORS[i % len(ColorScheme.SERIES_COLORS)]
                          for i in range(len(categories))]
        
        self.update()
    
    def draw_data(self, painter: QPainter):
        """Отрисовка столбцов"""
        if not self.categories or not self.values:
            return
        
        chart_rect = self.get_chart_rect()
        
        # Расчет размеров столбцов
        bar_width = chart_rect.width() / len(self.categories) * 0.8
        spacing = chart_rect.width() / len(self.categories) * 0.2
        max_value = max(self.values) if self.values else 1
        
        for i, (category, value) in enumerate(zip(self.categories, self.values)):
            # Позиция столбца
            x = chart_rect.left() + i * (bar_width + spacing) + spacing / 2
            height = (value / max_value) * chart_rect.height()
            y = chart_rect.bottom() - height
            
            # Градиент
            gradient = QLinearGradient(x, y, x, chart_rect.bottom())
            color = QColor(self.colors[i])
            gradient.setColorAt(0, color)
            gradient.setColorAt(1, color.darker(150))
            
            # Отрисовка столбца
            painter.fillRect(x, y, bar_width, height, gradient)
            
            # Значение
            if self.show_values:
                painter.setPen(QPen(QColor(ColorScheme.TEXT)))
                painter.setFont(QFont("Arial", 9))
                painter.drawText(QRectF(x, y - 20, bar_width, 20),
                               Qt.AlignmentFlag.AlignCenter, str(value))
            
            # Подпись категории
            painter.setPen(QPen(QColor(ColorScheme.TEXT)))
            painter.setFont(QFont("Arial", 8))
            painter.save()
            painter.translate(x + bar_width / 2, chart_rect.bottom() + 10)
            painter.rotate(45)
            painter.drawText(0, 0, category)
            painter.restore()


class PieChart(BaseChart):
    """Круговая диаграмма"""
    
    def __init__(self, title: str = "Pie Chart", parent=None):
        super().__init__(title, parent)
        self.slices = []  # [(name, value, color), ...]
        self.show_percentages = True
        self.exploded = None  # Индекс выделенного сегмента
    
    def set_data(self, data: List[Tuple[str, float]], colors: List[str] = None):
        """Установка данных"""
        self.slices = []
        
        if not colors:
            colors = ColorScheme.SERIES_COLORS
        
        for i, (name, value) in enumerate(data):
            color = colors[i % len(colors)]
            self.slices.append((name, value, color))
        
        self.update()
    
    def draw_data(self, painter: QPainter):
        """Отрисовка круговой диаграммы"""
        if not self.slices:
            return
        
        # Расчет центра и радиуса
        center_x = self.width() / 2
        center_y = self.height() / 2
        radius = min(center_x, center_y) - self.margin - 20
        
        # Расчет углов
        total = sum(value for _, value, _ in self.slices)
        if total == 0:
            return
        
        start_angle = 0
        
        for i, (name, value, color) in enumerate(self.slices):
            # Угол сегмента
            span_angle = int(value / total * 360 * 16)  # В 1/16 градуса
            
            # Смещение для выделенного сегмента
            offset_x = 0
            offset_y = 0
            if self.exploded == i:
                angle_rad = np.radians(start_angle / 16 + span_angle / 32)
                offset_x = 10 * np.cos(angle_rad)
                offset_y = -10 * np.sin(angle_rad)
            
            # Отрисовка сегмента
            rect = QRectF(
                center_x - radius + offset_x,
                center_y - radius + offset_y,
                radius * 2,
                radius * 2
            )
            
            painter.setBrush(QBrush(QColor(color)))
            painter.setPen(QPen(QColor(ColorScheme.BACKGROUND), 2))
            painter.drawPie(rect, start_angle, span_angle)
            
            # Подпись
            if self.show_percentages:
                percentage = value / total * 100
                label_angle = np.radians(start_angle / 16 + span_angle / 32)
                label_x = center_x + (radius * 0.7) * np.cos(label_angle) + offset_x
                label_y = center_y - (radius * 0.7) * np.sin(label_angle) + offset_y
                
                painter.setPen(QPen(QColor(ColorScheme.TEXT)))
                painter.setFont(QFont("Arial", 9, QFont.Weight.Bold))
                painter.drawText(QRectF(label_x - 30, label_y - 10, 60, 20),
                               Qt.AlignmentFlag.AlignCenter, f"{percentage:.1f}%")
            
            start_angle += span_angle
    
    def draw_legend(self, painter: QPainter):
        """Отрисовка легенды"""
        if not self.slices:
            return
        
        painter.setFont(QFont("Arial", 9))
        
        x = self.width() - 150
        y = self.margin + 20
        
        for name, value, color in self.slices:
            # Цветной квадрат
            painter.fillRect(x, y, 10, 10, QColor(color))
            
            # Название и значение
            painter.setPen(QPen(QColor(ColorScheme.TEXT)))
            painter.drawText(x + 15, y + 10, f"{name}: {value}")
            
            y += 20


class HeatmapChart(BaseChart):
    """Тепловая карта"""
    
    def __init__(self, title: str = "Heatmap", parent=None):
        super().__init__(title, parent)
        self.data_matrix = []
        self.row_labels = []
        self.col_labels = []
        self.color_map = 'thermal'  # 'thermal', 'rainbow', 'grayscale'
    
    def set_data(self, matrix: List[List[float]], 
                 row_labels: List[str] = None,
                 col_labels: List[str] = None):
        """Установка данных"""
        self.data_matrix = matrix
        self.row_labels = row_labels or [str(i) for i in range(len(matrix))]
        self.col_labels = col_labels or [str(i) for i in range(len(matrix[0]))] if matrix else []
        self.update()
    
    def draw_data(self, painter: QPainter):
        """Отрисовка тепловой карты"""
        if not self.data_matrix:
            return
        
        chart_rect = self.get_chart_rect()
        
        rows = len(self.data_matrix)
        cols = len(self.data_matrix[0]) if rows > 0 else 0
        
        if rows == 0 or cols == 0:
            return
        
        # Размер ячейки
        cell_width = chart_rect.width() / cols
        cell_height = chart_rect.height() / rows
        
        # Нахождение min/max для нормализации
        flat_data = [val for row in self.data_matrix for val in row]
        min_val = min(flat_data) if flat_data else 0
        max_val = max(flat_data) if flat_data else 1
        
        # Отрисовка ячеек
        for i, row in enumerate(self.data_matrix):
            for j, value in enumerate(row):
                # Позиция ячейки
                x = chart_rect.left() + j * cell_width
                y = chart_rect.top() + i * cell_height
                
                # Цвет на основе значения
                if max_val > min_val:
                    normalized = (value - min_val) / (max_val - min_val)
                else:
                    normalized = 0.5
                
                color = self._get_color_for_value(normalized)
                
                # Отрисовка ячейки
                painter.fillRect(x, y, cell_width, cell_height, color)
                
                # Граница
                painter.setPen(QPen(QColor(ColorScheme.GRID), 0.5))
                painter.drawRect(x, y, cell_width, cell_height)
        
        # Подписи строк
        painter.setPen(QPen(QColor(ColorScheme.TEXT)))
        painter.setFont(QFont("Arial", 8))
        
        for i, label in enumerate(self.row_labels):
            y = chart_rect.top() + i * cell_height + cell_height / 2
            painter.drawText(QRectF(5, y - 10, self.margin - 10, 20),
                           Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, label)
        
        # Подписи столбцов
        for j, label in enumerate(self.col_labels):
            x = chart_rect.left() + j * cell_width + cell_width / 2
            painter.save()
            painter.translate(x, chart_rect.bottom() + 10)
            painter.rotate(45)
            painter.drawText(0, 0, label)
            painter.restore()
    
    def _get_color_for_value(self, normalized: float) -> QColor:
        """Получение цвета для нормализованного значения"""
        if self.color_map == 'thermal':
            # От синего через зеленый к красному
            if normalized < 0.5:
                r = int(normalized * 2 * 255)
                g = int(normalized * 2 * 255)
                b = 255 - int(normalized * 2 * 255)
            else:
                r = 255
                g = 255 - int((normalized - 0.5) * 2 * 255)
                b = 0
        elif self.color_map == 'rainbow':
            # Радуга
            hue = int(normalized * 360)
            color = QColor()
            color.setHsv(hue, 255, 255)
            return color
        else:  # grayscale
            gray = int(normalized * 255)
            r = g = b = gray
        
        return QColor(r, g, b)


class RealTimeChart(LineChart):
    """График реального времени"""
    
    def __init__(self, title: str = "Real-Time Chart", 
                 max_points: int = 100, parent=None):
        super().__init__(title, parent)
        self.max_points = max_points
        self.time_window = 60  # Секунд
        self.auto_scroll = True
        
        # Таймер обновления
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_chart)
        self.update_timer.start(1000)  # Обновление каждую секунду
        
        # Буферы данных
        self.data_buffers = {}
    
    def add_data_point(self, series_name: str, value: float, timestamp: float = None):
        """Добавление точки данных"""
        if timestamp is None:
            timestamp = datetime.now().timestamp()
        
        # Инициализация буфера если нужно
        if series_name not in self.data_buffers:
            self.data_buffers[series_name] = deque(maxlen=self.max_points)
            color = ColorScheme.SERIES_COLORS[len(self.data_buffers) % len(ColorScheme.SERIES_COLORS)]
            self.series[series_name] = {'data': [], 'color': color}
        
        # Добавление точки
        self.data_buffers[series_name].append((timestamp, value))
        
        # Обновление серии
        self.series[series_name]['data'] = list(self.data_buffers[series_name])
        
        # Обновление диапазонов
        if self.auto_scroll:
            current_time = timestamp
            self.x_range = (current_time - self.time_window, current_time)
            
            # Y диапазон
            all_values = []
            for buffer in self.data_buffers.values():
                all_values.extend([v for t, v in buffer])
            
            if all_values:
                self.y_range = (min(all_values) * 0.9, max(all_values) * 1.1)
    
    def update_chart(self):
        """Обновление графика"""
        self.update()
    
    def clear_data(self):
        """Очистка данных"""
        self.data_buffers.clear()
        self.series.clear()
        self.update()


class ChartWidget(QWidget):
    """Виджет с набором графиков"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()
        
        # Демо данные
        self.generate_demo_data()
    
    def init_ui(self):
        """Инициализация интерфейса"""
        layout = QVBoxLayout()
        
        # Панель управления
        control_panel = self.create_control_panel()
        layout.addWidget(control_panel)
        
        # Табы с графиками
        self.tabs = QTabWidget()
        
        # Линейный график
        self.line_chart = LineChart("Сетевой трафик")
        self.tabs.addTab(self.line_chart, "📈 Линейный")
        
        # График реального времени
        self.realtime_chart = RealTimeChart("Мониторинг в реальном времени")
        self.tabs.addTab(self.realtime_chart, "📊 Real-Time")
        
        # Столбчатая диаграмма
        self.bar_chart = BarChart("Протоколы")
        self.tabs.addTab(self.bar_chart, "📊 Столбцы")
        
        # Круговая диаграмма
        self.pie_chart = PieChart("Распределение трафика")
        self.tabs.addTab(self.pie_chart, "🥧 Круговая")
        
        # Тепловая карта
        self.heatmap = HeatmapChart("Активность по часам")
        self.tabs.addTab(self.heatmap, "🔥 Тепловая")
        
        layout.addWidget(self.tabs)
        
        self.setLayout(layout)
        
        # Таймер для обновления real-time данных
        self.data_timer = QTimer()
        self.data_timer.timeout.connect(self.update_realtime_data)
        self.data_timer.start(1000)
    
    def create_control_panel(self) -> QWidget:
        """Создание панели управления"""
        panel = QGroupBox("Управление графиками")
        layout = QHBoxLayout()
        
        # Выбор типа данных
        layout.addWidget(QLabel("Данные:"))
        self.data_combo = QComboBox()
        self.data_combo.addItems([
            "Сетевой трафик", "CPU/Memory", "Угрозы",
            "DNS запросы", "Соединения"
        ])
        self.data_combo.currentIndexChanged.connect(self.change_data_source)
        layout.addWidget(self.data_combo)
        
        # Период времени
        layout.addWidget(QLabel("Период:"))
        self.period_combo = QComboBox()
        self.period_combo.addItems([
            "1 минута", "5 минут", "1 час", "24 часа"
        ])
        self.period_combo.currentIndexChanged.connect(self.change_time_period)
        layout.addWidget(self.period_combo)
        
        # Автообновление
        self.auto_update_check = QCheckBox("Автообновление")
        self.auto_update_check.setChecked(True)
        layout.addWidget(self.auto_update_check)
        
        layout.addStretch()
        
        # Кнопки
        self.refresh_btn = QPushButton("🔄 Обновить")
        self.refresh_btn.clicked.connect(self.refresh_data)
        layout.addWidget(self.refresh_btn)
        
        self.export_btn = QPushButton("💾 Экспорт")
        self.export_btn.clicked.connect(self.export_data)
        layout.addWidget(self.export_btn)
        
        panel.setLayout(layout)
        return panel
    
    def generate_demo_data(self):
        """Генерация демонстрационных данных"""
        # Линейный график - трафик
        x_data = list(range(0, 100, 5))
        download_data = [(x, random.randint(100, 1000) + x * 5) for x in x_data]
        upload_data = [(x, random.randint(50, 500) + x * 3) for x in x_data]
        
        self.line_chart.add_series("Download", download_data, ColorScheme.PRIMARY)
        self.line_chart.add_series("Upload", upload_data, ColorScheme.SECONDARY)
        
        # Столбчатая диаграмма - протоколы
        protocols = ["HTTP", "HTTPS", "DNS", "SSH", "Tor", "VPN", "Other"]
        values = [random.randint(100, 1000) for _ in protocols]
        self.bar_chart.set_data(protocols, values)
        
        # Круговая диаграмма
        traffic_data = [
            ("Encrypted", 650),
            ("HTTP", 200),
            ("DNS", 150),
            ("Other", 100)
        ]
        self.pie_chart.set_data(traffic_data)
        
        # Тепловая карта - активность по часам и дням
        heatmap_data = []
        for day in range(7):
            day_data = []
            for hour in range(24):
                # Симуляция активности (больше днем)
                if 9 <= hour <= 18:
                    value = random.randint(50, 100)
                elif 6 <= hour <= 22:
                    value = random.randint(20, 60)
                else:
                    value = random.randint(0, 30)
                day_data.append(value)
            heatmap_data.append(day_data)
        
        days = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"]
        hours = [str(h) for h in range(24)]
        
        self.heatmap.set_data(heatmap_data, days, hours)
    
    def update_realtime_data(self):
        """Обновление данных реального времени"""
        if not self.auto_update_check.isChecked():
            return
        
        # Добавление новых точек
        current_time = datetime.now().timestamp()
        
        # Симуляция данных
        download = random.randint(500, 1500) + random.random() * 100
        upload = random.randint(200, 800) + random.random() * 50
        
        self.realtime_chart.add_data_point("Download", download, current_time)
        self.realtime_chart.add_data_point("Upload", upload, current_time)
    
    def change_data_source(self, index: int):
        """Изменение источника данных"""
        # TODO: Загрузка реальных данных в зависимости от выбора
        self.refresh_data()
    
    def change_time_period(self, index: int):
        """Изменение временного периода"""
        periods = [60, 300, 3600, 86400]  # Секунды
        self.realtime_chart.time_window = periods[index]
    
    def refresh_data(self):
        """Обновление данных"""
        # TODO: Загрузка свежих данных
        self.generate_demo_data()
    
    def export_data(self):
        """Экспорт данных"""
        # TODO: Реализовать экспорт в PNG/CSV
        from PyQt6.QtWidgets import QFileDialog
        
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт графика",
            "chart.png",
            "Images (*.png *.jpg);;Data (*.csv)"
        )
        
        if filepath:
            # Простой экспорт скриншота текущего графика
            current_chart = self.tabs.currentWidget()
            if isinstance(current_chart, BaseChart):
                pixmap = current_chart.grab()
                pixmap.save(filepath)
                logger.info(f"График экспортирован: {filepath}")


# Тестирование
def main():
    """Тестирование графиков"""
    from PyQt6.QtWidgets import QApplication
    
    app = QApplication(sys.argv)
    
    # Темная тема
    app.setStyleSheet("""
        QWidget {
            background-color: #0a0e1a;
            color: #b0b8c4;
        }
        QTabWidget::pane {
            border: 1px solid #1e2633;
        }
        QTabBar::tab {
            background: #151923;
            padding: 8px 16px;
        }
        QTabBar::tab:selected {
            background: #1e2633;
        }
        QGroupBox {
            border: 1px solid #1e2633;
            border-radius: 5px;
            margin-top: 10px;
            padding-top: 10px;
        }
        QPushButton {
            background: #00d4ff;
            color: #0a0e1a;
            border: none;
            padding: 8px 16px;
            border-radius: 4px;
            font-weight: bold;
        }
        QPushButton:hover {
            background: #00aaff;
        }
    """)
    
    widget = ChartWidget()
    widget.setWindowTitle("AnonShield - Графики и визуализация")
    widget.resize(1000, 700)
    widget.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()