#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Интерактивная карта маршрутов для AnonShield
Визуализация VPN/Tor узлов и маршрутов на карте
"""

import os
import sys
import json
import time
import random
import requests
import threading
import logging
import folium
from folium import plugins
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from datetime import datetime

# PyQt6 импорты
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QComboBox, QCheckBox, QSlider, QGroupBox, QGridLayout,
    QListWidget, QSplitter, QFrame, QProgressBar, QSpinBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QTextEdit
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QThread, QUrl, pyqtSlot
from PyQt6.QtGui import QColor, QPalette, QFont, QIcon

# Попытка импорта WebEngine
try:
    from PyQt6.QtWebEngineWidgets import QWebEngineView
    WEBENGINE_AVAILABLE = True
except ImportError:
    WEBENGINE_AVAILABLE = False
    logging.warning("PyQt6-WebEngine не установлен. Карта будет экспортироваться в HTML")

logger = logging.getLogger(__name__)


@dataclass
class NetworkNode:
    """Узел сети (VPN/Tor/Proxy)"""
    node_id: str
    node_type: str  # 'vpn', 'tor_entry', 'tor_middle', 'tor_exit', 'proxy', 'client', 'target'
    ip: str
    latitude: float
    longitude: float
    country: str
    city: str
    asn: Optional[str] = None
    org: Optional[str] = None
    bandwidth: Optional[int] = None  # KB/s
    latency: Optional[float] = None  # ms
    status: str = 'unknown'  # 'online', 'offline', 'connecting', 'unknown'
    security_level: int = 0  # 0-10
    flags: List[str] = field(default_factory=list)  # ['exit', 'guard', 'fast', 'stable']
    timestamp: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict:
        """Преобразование в словарь для JSON"""
        return {
            'id': self.node_id,
            'type': self.node_type,
            'ip': self.ip,
            'lat': self.latitude,
            'lng': self.longitude,
            'country': self.country,
            'city': self.city,
            'asn': self.asn,
            'org': self.org,
            'bandwidth': self.bandwidth,
            'latency': self.latency,
            'status': self.status,
            'security': self.security_level,
            'flags': self.flags
        }


@dataclass  
class NetworkRoute:
    """Маршрут через узлы"""
    route_id: str
    nodes: List[NetworkNode]
    total_latency: float = 0
    total_bandwidth: int = 0
    creation_time: datetime = field(default_factory=datetime.now)
    active: bool = False
    
    def calculate_metrics(self):
        """Расчет метрик маршрута"""
        if self.nodes:
            # Суммарная задержка
            self.total_latency = sum(n.latency for n in self.nodes if n.latency)
            
            # Минимальная пропускная способность (узкое место)
            bandwidths = [n.bandwidth for n in self.nodes if n.bandwidth]
            self.total_bandwidth = min(bandwidths) if bandwidths else 0


class GeoIPService:
    """Сервис геолокации IP адресов"""
    
    def __init__(self):
        self.cache = {}
        self.services = [
            'http://ip-api.com/json/',
            'https://ipapi.co/{}/json/',
            'https://freegeoip.app/json/'
        ]
        
    def lookup(self, ip: str) -> Optional[Dict]:
        """Получение геоданных для IP"""
        # Проверка кэша
        if ip in self.cache:
            return self.cache[ip]
        
        # Локальные IP
        if ip.startswith(('192.168.', '10.', '172.', '127.')):
            return self._get_local_location()
        
        # Запрос к сервисам
        for service in self.services:
            try:
                if '{}' in service:
                    url = service.format(ip)
                else:
                    url = f"{service}{ip}"
                
                response = requests.get(url, timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    
                    # Нормализация данных
                    result = {
                        'ip': ip,
                        'country': data.get('country', data.get('country_name', 'Unknown')),
                        'country_code': data.get('countryCode', data.get('country_code', 'XX')),
                        'city': data.get('city', 'Unknown'),
                        'latitude': float(data.get('lat', data.get('latitude', 0))),
                        'longitude': float(data.get('lon', data.get('longitude', 0))),
                        'asn': data.get('as', data.get('asn', '')),
                        'org': data.get('org', data.get('organization', ''))
                    }
                    
                    self.cache[ip] = result
                    return result
                    
            except Exception as e:
                logger.debug(f"Ошибка геолокации {ip} через {service}: {e}")
                continue
        
        # Если все сервисы недоступны
        return self._get_default_location(ip)
    
    def _get_local_location(self) -> Dict:
        """Локация для локальных IP"""
        return {
            'ip': 'local',
            'country': 'Local Network',
            'country_code': 'LO',
            'city': 'Localhost',
            'latitude': 55.7558,  # Москва по умолчанию
            'longitude': 37.6173,
            'asn': 'AS0',
            'org': 'Local Network'
        }
    
    def _get_default_location(self, ip: str) -> Dict:
        """Дефолтная локация если геолокация недоступна"""
        # Генерация псевдослучайных координат на основе IP
        import hashlib
        hash_val = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)
        
        lat = (hash_val % 180) - 90
        lng = ((hash_val >> 8) % 360) - 180
        
        return {
            'ip': ip,
            'country': 'Unknown',
            'country_code': 'XX',
            'city': 'Unknown',
            'latitude': lat,
            'longitude': lng,
            'asn': 'Unknown',
            'org': 'Unknown'
        }


class TorNodesFetcher:
    """Загрузчик списка Tor узлов"""
    
    def __init__(self):
        self.nodes_cache = []
        self.last_update = None
        
    def fetch_nodes(self) -> List[Dict]:
        """Получение списка Tor узлов"""
        # Проверка кэша (обновление раз в час)
        if self.nodes_cache and self.last_update:
            if (datetime.now() - self.last_update).seconds < 3600:
                return self.nodes_cache
        
        try:
            # Попытка получить список с Onionoo
            response = requests.get(
                'https://onionoo.torproject.org/summary?limit=100&type=relay&running=true',
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                nodes = []
                
                for relay in data.get('relays', [])[:50]:  # Берем первые 50
                    nodes.append({
                        'fingerprint': relay.get('f', ''),
                        'nickname': relay.get('n', 'Unnamed'),
                        'addresses': relay.get('a', []),
                        'flags': relay.get('flg', []),
                        'country': relay.get('cc', 'XX'),
                        'as': relay.get('as', '')
                    })
                
                self.nodes_cache = nodes
                self.last_update = datetime.now()
                return nodes
                
        except Exception as e:
            logger.error(f"Ошибка загрузки Tor узлов: {e}")
        
        # Возврат демо-данных если API недоступен
        return self._get_demo_nodes()
    
    def _get_demo_nodes(self) -> List[Dict]:
        """Демо Tor узлы для тестирования"""
        countries = ['DE', 'NL', 'US', 'FR', 'CH', 'SE', 'FI', 'IS', 'CA', 'JP']
        nodes = []
        
        for i in range(20):
            nodes.append({
                'fingerprint': f"DEMO{i:04d}",
                'nickname': f"TorNode{i}",
                'addresses': [f"192.168.{i}.{i}"],
                'flags': random.sample(['Exit', 'Guard', 'Fast', 'Stable', 'Running'], 3),
                'country': random.choice(countries),
                'as': f"AS{random.randint(1000, 9999)}"
            })
        
        return nodes


class MapGenerator:
    """Генератор интерактивной карты"""
    
    def __init__(self):
        self.map = None
        self.markers = []
        self.lines = []
        
    def create_map(self, center: Tuple[float, float] = (51.505, -0.09), zoom: int = 3) -> folium.Map:
        """Создание базовой карты"""
        self.map = folium.Map(
            location=center,
            zoom_start=zoom,
            tiles='CartoDB dark_matter',
            prefer_canvas=True
        )
        
        # Добавление дополнительных тайлов
        folium.TileLayer('OpenStreetMap').add_to(self.map)
        folium.TileLayer('Stamen Toner').add_to(self.map)
        
        # Контроль слоев
        folium.LayerControl().add_to(self.map)
        
        return self.map
    
    def add_node(self, node: NetworkNode):
        """Добавление узла на карту"""
        # Выбор иконки и цвета по типу узла
        icon_config = {
            'client': {'color': 'green', 'icon': 'home', 'prefix': 'fa'},
            'vpn': {'color': 'blue', 'icon': 'shield', 'prefix': 'fa'},
            'tor_entry': {'color': 'purple', 'icon': 'sign-in', 'prefix': 'fa'},
            'tor_middle': {'color': 'purple', 'icon': 'random', 'prefix': 'fa'},
            'tor_exit': {'color': 'purple', 'icon': 'sign-out', 'prefix': 'fa'},
            'proxy': {'color': 'orange', 'icon': 'exchange', 'prefix': 'fa'},
            'target': {'color': 'red', 'icon': 'globe', 'prefix': 'fa'}
        }
        
        config = icon_config.get(node.node_type, {'color': 'gray', 'icon': 'question', 'prefix': 'fa'})
        
        # Создание попапа с информацией
        popup_html = f"""
        <div style="font-family: monospace; min-width: 200px;">
            <h4>{node.node_type.upper()}</h4>
            <b>IP:</b> {node.ip}<br>
            <b>Страна:</b> {node.country}<br>
            <b>Город:</b> {node.city}<br>
            <b>ASN:</b> {node.asn or 'N/A'}<br>
            <b>Орг:</b> {node.org or 'N/A'}<br>
            <b>Статус:</b> <span style="color: {'green' if node.status == 'online' else 'red'}">{node.status}</span><br>
            <b>Задержка:</b> {node.latency or 'N/A'} ms<br>
            <b>Пропускная:</b> {node.bandwidth or 'N/A'} KB/s<br>
            <b>Безопасность:</b> {node.security_level}/10
        </div>
        """
        
        # Создание маркера
        marker = folium.Marker(
            location=[node.latitude, node.longitude],
            popup=folium.Popup(popup_html, max_width=300),
            tooltip=f"{node.node_type}: {node.ip}",
            icon=folium.Icon(
                color=config['color'],
                icon=config['icon'],
                prefix=config['prefix']
            )
        )
        
        marker.add_to(self.map)
        self.markers.append(marker)
        
        # Добавление круга для визуализации активности
        if node.status == 'online':
            folium.Circle(
                location=[node.latitude, node.longitude],
                radius=50000,  # 50km
                color=config['color'],
                fill=True,
                fillOpacity=0.2,
                weight=1
            ).add_to(self.map)
    
    def add_route(self, route: NetworkRoute, animated: bool = True):
        """Добавление маршрута на карту"""
        if len(route.nodes) < 2:
            return
        
        # Координаты узлов
        coordinates = [[n.latitude, n.longitude] for n in route.nodes]
        
        # Цвет линии в зависимости от статуса
        if route.active:
            line_color = '#00ff00'  # Зеленый для активного
            line_weight = 3
        else:
            line_color = '#ffaa00'  # Оранжевый для неактивного
            line_weight = 2
        
        if animated:
            # Анимированная линия
            plugins.AntPath(
                locations=coordinates,
                color=line_color,
                weight=line_weight,
                opacity=0.8,
                delay=800,
                dash_array=[10, 20],
                pulse_color='#ffffff'
            ).add_to(self.map)
        else:
            # Обычная линия
            folium.PolyLine(
                locations=coordinates,
                color=line_color,
                weight=line_weight,
                opacity=0.8
            ).add_to(self.map)
        
        # Добавление стрелок направления
        for i in range(len(coordinates) - 1):
            self._add_arrow(coordinates[i], coordinates[i + 1], line_color)
    
    def _add_arrow(self, start: List[float], end: List[float], color: str):
        """Добавление стрелки между двумя точками"""
        # Расчет середины
        mid_lat = (start[0] + end[0]) / 2
        mid_lng = (start[1] + end[1]) / 2
        
        # Добавление маркера-стрелки
        folium.RegularPolygonMarker(
            location=[mid_lat, mid_lng],
            number_of_sides=3,
            radius=8,
            rotation=self._calculate_bearing(start, end),
            color=color,
            fill=True,
            fillColor=color,
            fillOpacity=0.8,
            weight=1
        ).add_to(self.map)
    
    def _calculate_bearing(self, start: List[float], end: List[float]) -> float:
        """Расчет направления между двумя точками"""
        lat1, lon1 = np.radians(start)
        lat2, lon2 = np.radians(end)
        
        dlon = lon2 - lon1
        
        x = np.sin(dlon) * np.cos(lat2)
        y = np.cos(lat1) * np.sin(lat2) - np.sin(lat1) * np.cos(lat2) * np.cos(dlon)
        
        bearing = np.degrees(np.arctan2(x, y))
        return (bearing + 360) % 360
    
    def add_heatmap(self, nodes: List[NetworkNode]):
        """Добавление тепловой карты активности"""
        heat_data = [[n.latitude, n.longitude, n.bandwidth or 100] 
                     for n in nodes if n.status == 'online']
        
        if heat_data:
            plugins.HeatMap(
                heat_data,
                min_opacity=0.2,
                max_zoom=18,
                radius=15,
                blur=10,
                gradient={
                    0.0: 'blue',
                    0.5: 'lime',
                    0.7: 'orange',
                    1.0: 'red'
                }
            ).add_to(self.map)
    
    def save_map(self, filepath: str):
        """Сохранение карты в HTML файл"""
        if self.map:
            self.map.save(filepath)
            logger.info(f"Карта сохранена: {filepath}")


class InteractiveMapWidget(QWidget):
    """Виджет интерактивной карты для PyQt6"""
    
    # Сигналы
    nodeClicked = pyqtSignal(str)  # ID узла
    routeUpdated = pyqtSignal(str)  # ID маршрута
    
    def __init__(self, parent=None):
        super().__init__(parent)
        
        self.nodes = {}
        self.routes = {}
        self.current_route = None
        
        self.geoip_service = GeoIPService()
        self.tor_fetcher = TorNodesFetcher()
        self.map_generator = MapGenerator()
        
        self.map_html_path = Path.home() / '.anonshield/map.html'
        self.map_html_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.init_ui()
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_map)
        self.update_timer.start(5000)  # Обновление каждые 5 секунд
    
    def init_ui(self):
        """Инициализация интерфейса"""
        layout = QVBoxLayout()
        
        # Панель управления
        control_panel = self.create_control_panel()
        layout.addWidget(control_panel)
        
        # Разделитель
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Левая панель - информация
        info_panel = self.create_info_panel()
        splitter.addWidget(info_panel)
        
        # Правая панель - карта
        if WEBENGINE_AVAILABLE:
            self.web_view = QWebEngineView()
            splitter.addWidget(self.web_view)
        else:
            self.map_label = QLabel("Карта экспортируется в HTML\nОткройте в браузере")
            self.map_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            splitter.addWidget(self.map_label)
        
        splitter.setSizes([300, 700])
        layout.addWidget(splitter)
        
        self.setLayout(layout)
        
        # Генерация начальной карты
        self.generate_initial_map()
    
    def create_control_panel(self) -> QWidget:
        """Создание панели управления"""
        panel = QGroupBox("Управление картой")
        layout = QHBoxLayout()
        
        # Тип карты
        layout.addWidget(QLabel("Тип:"))
        self.map_type_combo = QComboBox()
        self.map_type_combo.addItems([
            "Темная", "Светлая", "Спутник", "Топография"
        ])
        self.map_type_combo.currentIndexChanged.connect(self.change_map_type)
        layout.addWidget(self.map_type_combo)
        
        # Показать элементы
        self.show_vpn_check = QCheckBox("VPN")
        self.show_vpn_check.setChecked(True)
        self.show_vpn_check.toggled.connect(self.update_map)
        layout.addWidget(self.show_vpn_check)
        
        self.show_tor_check = QCheckBox("Tor")
        self.show_tor_check.setChecked(True)
        self.show_tor_check.toggled.connect(self.update_map)
        layout.addWidget(self.show_tor_check)
        
        self.show_proxy_check = QCheckBox("Proxy")
        self.show_proxy_check.setChecked(True)
        self.show_proxy_check.toggled.connect(self.update_map)
        layout.addWidget(self.show_proxy_check)
        
        # Анимация
        self.animation_check = QCheckBox("Анимация")
        self.animation_check.setChecked(True)
        layout.addWidget(self.animation_check)
        
        # Тепловая карта
        self.heatmap_check = QCheckBox("Тепловая карта")
        self.heatmap_check.toggled.connect(self.update_map)
        layout.addWidget(self.heatmap_check)
        
        layout.addStretch()
        
        # Кнопки
        self.refresh_btn = QPushButton("🔄 Обновить")
        self.refresh_btn.clicked.connect(self.refresh_map)
        layout.addWidget(self.refresh_btn)
        
        self.export_btn = QPushButton("💾 Экспорт")
        self.export_btn.clicked.connect(self.export_map)
        layout.addWidget(self.export_btn)
        
        panel.setLayout(layout)
        return panel
    
    def create_info_panel(self) -> QWidget:
        """Создание информационной панели"""
        panel = QWidget()
        layout = QVBoxLayout()
        
        # Статистика
        stats_group = QGroupBox("Статистика")
        stats_layout = QGridLayout()
        
        self.stats_labels = {}
        stats = [
            ('total_nodes', 'Всего узлов:'),
            ('online_nodes', 'Онлайн:'),
            ('vpn_nodes', 'VPN:'),
            ('tor_nodes', 'Tor:'),
            ('proxy_nodes', 'Proxy:'),
            ('total_bandwidth', 'Пропускная:'),
            ('avg_latency', 'Ср. задержка:')
        ]
        
        for i, (key, label) in enumerate(stats):
            label_widget = QLabel(label)
            value_widget = QLabel("0")
            value_widget.setFont(QFont("Consolas", 10))
            self.stats_labels[key] = value_widget
            
            stats_layout.addWidget(label_widget, i, 0)
            stats_layout.addWidget(value_widget, i, 1)
        
        stats_group.setLayout(stats_layout)
        layout.addWidget(stats_group)
        
        # Список узлов
        nodes_group = QGroupBox("Активные узлы")
        nodes_layout = QVBoxLayout()
        
        self.nodes_table = QTableWidget()
        self.nodes_table.setColumnCount(4)
        self.nodes_table.setHorizontalHeaderLabels([
            "Тип", "IP", "Страна", "Статус"
        ])
        self.nodes_table.horizontalHeader().setStretchLastSection(True)
        nodes_layout.addWidget(self.nodes_table)
        
        nodes_group.setLayout(nodes_layout)
        layout.addWidget(nodes_group)
        
        # Лог событий
        log_group = QGroupBox("События")
        log_layout = QVBoxLayout()
        
        self.event_log = QTextEdit()
        self.event_log.setReadOnly(True)
        self.event_log.setMaximumHeight(100)
        log_layout.addWidget(self.event_log)
        
        log_group.setLayout(log_layout)
        layout.addWidget(log_group)
        
        panel.setLayout(layout)
        return panel
    
    def generate_initial_map(self):
        """Генерация начальной карты"""
        # Создание карты
        self.map_generator.create_map(center=(55.7558, 37.6173), zoom=3)
        
        # Добавление демо-узлов
        self.add_demo_nodes()
        
        # Сохранение и отображение
        self.save_and_display_map()
    
    def add_demo_nodes(self):
        """Добавление демонстрационных узлов"""
        # Клиент (Москва)
        client_node = NetworkNode(
            node_id="client",
            node_type="client",
            ip="192.168.1.100",
            latitude=55.7558,
            longitude=37.6173,
            country="Russia",
            city="Moscow",
            status="online",
            security_level=5
        )
        self.add_node(client_node)
        
        # VPN узлы
        vpn_locations = [
            ("vpn1", "185.220.101.45", 52.5200, 13.4050, "Germany", "Berlin"),
            ("vpn2", "45.83.64.133", 52.3667, 4.8945, "Netherlands", "Amsterdam"),
            ("vpn3", "193.189.100.201", 46.9480, 7.4474, "Switzerland", "Bern")
        ]
        
        for vpn_id, ip, lat, lng, country, city in vpn_locations:
            vpn_node = NetworkNode(
                node_id=vpn_id,
                node_type="vpn",
                ip=ip,
                latitude=lat,
                longitude=lng,
                country=country,
                city=city,
                status="online",
                bandwidth=random.randint(1000, 10000),
                latency=random.randint(10, 50),
                security_level=8
            )
            self.add_node(vpn_node)
        
        # Tor узлы
        tor_nodes = self.tor_fetcher.fetch_nodes()[:5]
        for i, tor_data in enumerate(tor_nodes):
            # Генерация случайных координат для демо
            lat = random.uniform(40, 60)
            lng = random.uniform(-10, 30)
            
            tor_node = NetworkNode(
                node_id=f"tor_{i}",
                node_type=f"tor_{'exit' if 'Exit' in tor_data.get('flags', []) else 'middle'}",
                ip=tor_data.get('addresses', ['N/A'])[0],
                latitude=lat,
                longitude=lng,
                country=tor_data.get('country', 'Unknown'),
                city="Unknown",
                status="online",
                flags=tor_data.get('flags', []),
                security_level=9
            )
            self.add_node(tor_node)
        
        # Создание маршрута
        route_nodes = [
            self.nodes.get("client"),
            self.nodes.get("vpn1"),
            list(self.nodes.values())[4] if len(self.nodes) > 4 else None,
            list(self.nodes.values())[5] if len(self.nodes) > 5 else None
        ]
        route_nodes = [n for n in route_nodes if n]
        
        if len(route_nodes) > 1:
            route = NetworkRoute(
                route_id="main_route",
                nodes=route_nodes,
                active=True
            )
            route.calculate_metrics()
            self.add_route(route)
    
    def add_node(self, node: NetworkNode):
        """Добавление узла"""
        self.nodes[node.node_id] = node
        self.map_generator.add_node(node)
        
        # Обновление таблицы
        row = self.nodes_table.rowCount()
        self.nodes_table.insertRow(row)
        self.nodes_table.setItem(row, 0, QTableWidgetItem(node.node_type))
        self.nodes_table.setItem(row, 1, QTableWidgetItem(node.ip))
        self.nodes_table.setItem(row, 2, QTableWidgetItem(node.country))
        self.nodes_table.setItem(row, 3, QTableWidgetItem(node.status))
        
        # Лог
        self.log_event(f"Добавлен узел: {node.node_type} ({node.ip})")
    
    def add_route(self, route: NetworkRoute):
        """Добавление маршрута"""
        self.routes[route.route_id] = route
        self.map_generator.add_route(route, animated=self.animation_check.isChecked())
        
        if route.active:
            self.current_route = route
        
        # Лог
        self.log_event(f"Добавлен маршрут: {len(route.nodes)} узлов")
        
        # Сигнал
        self.routeUpdated.emit(route.route_id)
    
    def update_map(self):
        """Обновление карты"""
        # Пересоздание карты
        self.map_generator.create_map(center=(55.7558, 37.6173), zoom=3)
        
        # Добавление узлов с фильтрацией
        for node in self.nodes.values():
            if node.node_type == 'vpn' and not self.show_vpn_check.isChecked():
                continue
            if 'tor' in node.node_type and not self.show_tor_check.isChecked():
                continue
            if node.node_type == 'proxy' and not self.show_proxy_check.isChecked():
                continue
            
            self.map_generator.add_node(node)
        
        # Добавление маршрутов
        for route in self.routes.values():
            self.map_generator.add_route(route, animated=self.animation_check.isChecked())
        
        # Тепловая карта
        if self.heatmap_check.isChecked():
            self.map_generator.add_heatmap(list(self.nodes.values()))
        
        # Обновление статистики
        self.update_statistics()
        
        # Сохранение и отображение
        self.save_and_display_map()
    
    def update_statistics(self):
        """Обновление статистики"""
        total_nodes = len(self.nodes)
        online_nodes = sum(1 for n in self.nodes.values() if n.status == 'online')
        vpn_nodes = sum(1 for n in self.nodes.values() if n.node_type == 'vpn')
        tor_nodes = sum(1 for n in self.nodes.values() if 'tor' in n.node_type)
        proxy_nodes = sum(1 for n in self.nodes.values() if n.node_type == 'proxy')
        
        total_bandwidth = sum(n.bandwidth or 0 for n in self.nodes.values())
        latencies = [n.latency for n in self.nodes.values() if n.latency]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0
        
        self.stats_labels['total_nodes'].setText(str(total_nodes))
        self.stats_labels['online_nodes'].setText(str(online_nodes))
        self.stats_labels['vpn_nodes'].setText(str(vpn_nodes))
        self.stats_labels['tor_nodes'].setText(str(tor_nodes))
        self.stats_labels['proxy_nodes'].setText(str(proxy_nodes))
        self.stats_labels['total_bandwidth'].setText(f"{total_bandwidth/1000:.1f} MB/s")
        self.stats_labels['avg_latency'].setText(f"{avg_latency:.1f} ms")
    
    def save_and_display_map(self):
        """Сохранение и отображение карты"""
        # Сохранение HTML
        self.map_generator.save_map(str(self.map_html_path))
        
        # Отображение
        if WEBENGINE_AVAILABLE and hasattr(self, 'web_view'):
            self.web_view.setUrl(QUrl.fromLocalFile(str(self.map_html_path)))
        else:
            self.map_label.setText(f"Карта сохранена:\n{self.map_html_path}\n\nОткройте в браузере")
    
    def refresh_map(self):
        """Обновление карты"""
        self.log_event("Обновление карты...")
        
        # Обновление геолокации для всех узлов
        for node in self.nodes.values():
            if node.ip and not node.ip.startswith(('192.168.', '10.', '172.')):
                geo_data = self.geoip_service.lookup(node.ip)
                if geo_data:
                    node.latitude = geo_data['latitude']
                    node.longitude = geo_data['longitude']
                    node.country = geo_data['country']
                    node.city = geo_data['city']
        
        self.update_map()
        self.log_event("Карта обновлена")
    
    def export_map(self):
        """Экспорт карты"""
        from PyQt6.QtWidgets import QFileDialog
        
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт карты",
            str(Path.home() / "anonshield_map.html"),
            "HTML Files (*.html)"
        )
        
        if filepath:
            import shutil
            shutil.copy(str(self.map_html_path), filepath)
            self.log_event(f"Карта экспортирована: {filepath}")
    
    def change_map_type(self, index: int):
        """Изменение типа карты"""
        map_types = [
            'CartoDB dark_matter',
            'OpenStreetMap',
            'Stamen Terrain',
            'Stamen Toner'
        ]
        
        # Пересоздание карты с новым типом
        # TODO: Реализовать смену типа карты
        self.update_map()
    
    def log_event(self, message: str):
        """Добавление события в лог"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.event_log.append(f"[{timestamp}] {message}")
    
    def get_current_route(self) -> Optional[NetworkRoute]:
        """Получение текущего маршрута"""
        return self.current_route
    
    def clear_map(self):
        """Очистка карты"""
        self.nodes.clear()
        self.routes.clear()
        self.current_route = None
        self.nodes_table.setRowCount(0)
        self.event_log.clear()
        self.update_map()


# Тестирование
def main():
    """Тестирование виджета карты"""
    from PyQt6.QtWidgets import QApplication
    
    app = QApplication(sys.argv)
    
    # Установка темной темы
    app.setStyleSheet("""
        QWidget {
            background-color: #2b2b2b;
            color: #ffffff;
        }
        QGroupBox {
            border: 1px solid #555;
            border-radius: 5px;
            margin-top: 10px;
            padding-top: 10px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 10px;
        }
    """)
    
    widget = InteractiveMapWidget()
    widget.setWindowTitle("AnonShield - Карта маршрутов")
    widget.resize(1200, 800)
    widget.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()