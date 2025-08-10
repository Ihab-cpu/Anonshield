#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Полная интеграция всех компонентов защиты AnonShield
Объединение базовых и расширенных модулей в единую систему
"""

import os
import sys
import time
import json
import yaml
import pickle
import sqlite3
import asyncio
import concurrent.futures
from pathlib import Path
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict
from enum import Enum, auto
from datetime import datetime, timedelta
import threading
import queue
import logging

# Импорт базовых и расширенных модулей
from .firewall import (
    FirewallManager, KillSwitch, NetworkMonitor, 
    DNSProtection, FirewallRule, RuleAction, RuleDirection
)
from .firewall_advanced import (
    LeakProtection, AITrafficAnalyzer, AdvancedProtection,
    GeoFirewall, AntiForensics, IntegrityMonitor,
    ActiveDefense, QuantumResistantProtection,
    SideChannelProtection, ExternalIntegration
)

# Настройка логирования
logger = logging.getLogger(__name__)


class SecurityLevel(Enum):
    """Уровни безопасности системы"""
    OFF = 0
    MINIMAL = 1      # Только базовый файрвол
    STANDARD = 2     # KillSwitch + DNS защита
    ENHANCED = 3     # + Мониторинг + Защита от утечек
    HIGH = 4         # + AI анализ + Гео-блокировка
    MAXIMUM = 5      # + Активная защита + Анти-форензика
    PARANOID = 6     # Все компоненты на максимум
    STEALTH = 7      # Режим невидимости


class ThreatLevel(Enum):
    """Уровни угроз"""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class SecurityEvent:
    """Событие безопасности"""
    timestamp: datetime
    event_type: str
    severity: ThreatLevel
    source: str
    description: str
    data: Dict[str, Any]
    action_taken: Optional[str] = None
    
    def to_dict(self) -> Dict:
        """Преобразование в словарь"""
        result = asdict(self)
        result['timestamp'] = self.timestamp.isoformat()
        result['severity'] = self.severity.value
        return result


class SecurityEventHandler:
    """Обработчик событий безопасности"""
    
    def __init__(self, db_path: str = "/var/lib/anonshield/events.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_queue = queue.Queue()
        self.handlers: Dict[str, List[Callable]] = {}
        self.running = False
        self._init_database()
        
    def _init_database(self):
        """Инициализация базы данных событий"""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                description TEXT,
                data TEXT,
                action_taken TEXT,
                INDEX idx_timestamp (timestamp),
                INDEX idx_severity (severity)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def start(self):
        """Запуск обработчика"""
        self.running = True
        threading.Thread(target=self._process_events, daemon=True).start()
    
    def stop(self):
        """Остановка обработчика"""
        self.running = False
    
    def _process_events(self):
        """Обработка очереди событий"""
        while self.running:
            try:
                if not self.event_queue.empty():
                    event = self.event_queue.get(timeout=1)
                    self._handle_event(event)
                    self._store_event(event)
                else:
                    time.sleep(0.1)
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Ошибка обработки события: {e}")
    
    def _handle_event(self, event: SecurityEvent):
        """Обработка конкретного события"""
        # Вызов зарегистрированных обработчиков
        if event.event_type in self.handlers:
            for handler in self.handlers[event.event_type]:
                try:
                    handler(event)
                except Exception as e:
                    logger.error(f"Ошибка в обработчике {handler}: {e}")
        
        # Общие обработчики для всех событий
        if '*' in self.handlers:
            for handler in self.handlers['*']:
                try:
                    handler(event)
                except Exception as e:
                    logger.error(f"Ошибка в общем обработчике: {e}")
    
    def _store_event(self, event: SecurityEvent):
        """Сохранение события в БД"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO security_events 
                (timestamp, event_type, severity, source, description, data, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event.timestamp.isoformat(),
                event.event_type,
                event.severity.value,
                event.source,
                event.description,
                json.dumps(event.data),
                event.action_taken
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Ошибка сохранения события: {e}")
    
    def register_handler(self, event_type: str, handler: Callable):
        """Регистрация обработчика для типа события"""
        if event_type not in self.handlers:
            self.handlers[event_type] = []
        self.handlers[event_type].append(handler)
    
    def emit(self, event: SecurityEvent):
        """Отправка события в очередь"""
        self.event_queue.put(event)
    
    def get_recent_events(self, hours: int = 24, severity: Optional[ThreatLevel] = None) -> List[Dict]:
        """Получение недавних событий"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            since = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            if severity:
                cursor.execute("""
                    SELECT * FROM security_events 
                    WHERE timestamp > ? AND severity = ?
                    ORDER BY timestamp DESC
                """, (since, severity.value))
            else:
                cursor.execute("""
                    SELECT * FROM security_events 
                    WHERE timestamp > ?
                    ORDER BY timestamp DESC
                """, (since,))
            
            events = []
            for row in cursor.fetchall():
                events.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'event_type': row[2],
                    'severity': row[3],
                    'source': row[4],
                    'description': row[5],
                    'data': json.loads(row[6]) if row[6] else {},
                    'action_taken': row[7]
                })
            
            conn.close()
            return events
            
        except Exception as e:
            logger.error(f"Ошибка получения событий: {e}")
            return []


class AutoResponseSystem:
    """Система автоматического реагирования на угрозы"""
    
    def __init__(self, firewall_manager):
        self.firewall = firewall_manager
        self.rules = []
        self.active = False
        
    def add_rule(self, condition: Dict, action: Dict):
        """Добавление правила автоматического реагирования"""
        self.rules.append({
            'condition': condition,
            'action': action,
            'triggered_count': 0,
            'last_triggered': None
        })
    
    def evaluate(self, event: SecurityEvent) -> Optional[str]:
        """Оценка события и выполнение действий"""
        if not self.active:
            return None
        
        for rule in self.rules:
            if self._match_condition(event, rule['condition']):
                action_result = self._execute_action(event, rule['action'])
                rule['triggered_count'] += 1
                rule['last_triggered'] = datetime.now()
                return action_result
        
        return None
    
    def _match_condition(self, event: SecurityEvent, condition: Dict) -> bool:
        """Проверка соответствия условию"""
        # Проверка типа события
        if 'event_type' in condition:
            if event.event_type != condition['event_type']:
                return False
        
        # Проверка уровня угрозы
        if 'min_severity' in condition:
            min_level = ThreatLevel[condition['min_severity']]
            if event.severity.value < min_level.value:
                return False
        
        # Проверка источника
        if 'source_pattern' in condition:
            import re
            if not re.match(condition['source_pattern'], event.source):
                return False
        
        # Проверка данных события
        if 'data_contains' in condition:
            for key, value in condition['data_contains'].items():
                if key not in event.data or event.data[key] != value:
                    return False
        
        return True
    
    def _execute_action(self, event: SecurityEvent, action: Dict) -> str:
        """Выполнение действия"""
        action_type = action.get('type')
        
        try:
            if action_type == 'block_ip':
                ip = event.data.get('ip') or action.get('ip')
                if ip:
                    self.firewall.killswitch.add_whitelist_ip(ip)
                    return f"Заблокирован IP: {ip}"
            
            elif action_type == 'enable_killswitch':
                self.firewall.killswitch.enable()
                return "KillSwitch активирован"
            
            elif action_type == 'increase_security':
                current_level = self.firewall.security_level
                if current_level < SecurityLevel.PARANOID:
                    new_level = SecurityLevel(current_level.value + 1)
                    self.firewall.set_security_level(new_level)
                    return f"Уровень безопасности повышен до {new_level.name}"
            
            elif action_type == 'emergency_shutdown':
                self.firewall.emergency_shutdown()
                return "Выполнено экстренное отключение"
            
            elif action_type == 'clear_logs':
                self.firewall.anti_forensics.clear_system_logs()
                return "Логи очищены"
            
            elif action_type == 'rotate_identity':
                # Ротация MAC, новая Tor цепь, смена DNS
                self.firewall.active_defense.rotate_mac_address()
                return "Идентичность изменена"
            
            elif action_type == 'notify':
                # Отправка уведомления (требует настройки)
                message = action.get('message', 'Обнаружена угроза')
                logger.warning(f"УВЕДОМЛЕНИЕ: {message}")
                return f"Отправлено уведомление: {message}"
            
            elif action_type == 'custom_script':
                script_path = action.get('script')
                if script_path and Path(script_path).exists():
                    import subprocess
                    subprocess.run([script_path], capture_output=True)
                    return f"Выполнен скрипт: {script_path}"
            
        except Exception as e:
            logger.error(f"Ошибка выполнения действия {action_type}: {e}")
            return f"Ошибка: {e}"
        
        return "Действие не определено"


class CompleteFirewallSystem:
    """Полная система защиты с интеграцией всех компонентов"""
    
    def __init__(self, config_path: str = "/etc/anonshield/firewall.yaml"):
        # Загрузка конфигурации
        self.config_path = Path(config_path)
        self.config = self._load_config()
        
        # Инициализация компонентов
        self._init_components()
        
        # Система событий
        self.event_handler = SecurityEventHandler()
        self.auto_response = AutoResponseSystem(self)
        
        # Состояние системы
        self.security_level = SecurityLevel.OFF
        self.active = False
        self.start_time = None
        self.statistics = {
            'events_total': 0,
            'threats_blocked': 0,
            'data_protected_gb': 0,
            'uptime_hours': 0
        }
        
        # Настройка обработчиков событий
        self._setup_event_handlers()
        
        # Запуск фоновых задач
        self._start_background_tasks()
    
    def _load_config(self) -> Dict:
        """Загрузка конфигурации"""
        if self.config_path.exists():
            try:
                with open(self.config_path, 'r') as f:
                    return yaml.safe_load(f)
            except:
                pass
        
        # Дефолтная конфигурация
        return {
            'security': {
                'default_level': 'STANDARD',
                'auto_escalate': True,
                'paranoid_triggers': ['rootkit_detected', 'mitm_detected']
            },
            'network': {
                'allowed_countries': ['CH', 'IS', 'NO', 'FI'],
                'blocked_countries': ['CN', 'RU', 'KP', 'IR'],
                'trusted_dns': ['1.1.1.1', '9.9.9.9'],
                'vpn_interfaces': ['tun0', 'wg0']
            },
            'monitoring': {
                'ai_training_hours': 24,
                'integrity_check_interval': 3600,
                'network_scan_interval': 60
            },
            'protection': {
                'anti_forensics': True,
                'quantum_resistant': True,
                'side_channel_protection': True,
                'decoy_traffic_intensity': 'medium'
            },
            'response': {
                'auto_response_enabled': True,
                'emergency_wipe_on_panic': False,
                'notification_webhook': None
            }
        }
    
    def _init_components(self):
        """Инициализация всех компонентов защиты"""
        # Базовые компоненты
        self.killswitch = KillSwitch()
        self.network_monitor = NetworkMonitor()
        self.dns_protection = DNSProtection()
        
        # Расширенные компоненты
        self.leak_protection = LeakProtection()
        self.ai_analyzer = AITrafficAnalyzer()
        self.advanced_protection = AdvancedProtection()
        self.geo_firewall = GeoFirewall()
        self.anti_forensics = AntiForensics()
        self.integrity_monitor = IntegrityMonitor()
        self.active_defense = ActiveDefense()
        self.quantum_protection = QuantumResistantProtection()
        self.side_channel_protection = SideChannelProtection()
        self.external_integration = ExternalIntegration()
        
        logger.info("Все компоненты защиты инициализированы")
    
    def _setup_event_handlers(self):
        """Настройка обработчиков событий"""
        # Обработчик критических событий
        def handle_critical(event: SecurityEvent):
            if event.severity == ThreatLevel.CRITICAL:
                logger.critical(f"КРИТИЧЕСКАЯ УГРОЗА: {event.description}")
                
                # Автоматическое повышение безопасности
                if self.config['security']['auto_escalate']:
                    self.set_security_level(SecurityLevel.PARANOID)
                
                # Проверка на триггеры режима паники
                if event.event_type in self.config['security']['paranoid_triggers']:
                    if self.config['response']['emergency_wipe_on_panic']:
                        self.anti_forensics.enable_panic_mode()
        
        self.event_handler.register_handler('*', handle_critical)
        
        # Обработчик сетевых атак
        def handle_network_attack(event: SecurityEvent):
            if 'ip' in event.data:
                attacking_ip = event.data['ip']
                
                # Проверка репутации
                reputation = self.external_integration.check_ip_reputation(attacking_ip)
                
                if reputation['malicious']:
                    # Блокировка IP
                    self.killswitch.add_whitelist_ip(attacking_ip)
                    
                    # Проверка страны
                    country = self.geo_firewall.check_ip_country(attacking_ip)
                    if country and country not in self.config['network']['allowed_countries']:
                        self.geo_firewall.block_country(country)
        
        self.event_handler.register_handler('network_attack', handle_network_attack)
        
        # Обработчик изменений целостности
        def handle_integrity_violation(event: SecurityEvent):
            if event.event_type == 'file_modified':
                file_path = event.data.get('file')
                
                # Критические файлы требуют немедленной реакции
                critical_files = ['/etc/passwd', '/etc/shadow', '/etc/sudoers']
                
                if file_path in critical_files:
                    logger.critical(f"Критический файл изменен: {file_path}")
                    
                    # Создание резервной копии
                    import shutil
                    backup_path = f"{file_path}.backup.{int(time.time())}"
                    shutil.copy2(file_path, backup_path)
                    
                    # Восстановление из базовой линии если возможно
                    # TODO: Implement restoration
        
        self.event_handler.register_handler('integrity_violation', handle_integrity_violation)
    
    def _start_background_tasks(self):
        """Запуск фоновых задач мониторинга"""
        # Периодическая проверка целостности
        def integrity_check_loop():
            while self.active:
                try:
                    if self.security_level.value >= SecurityLevel.ENHANCED.value:
                        results = self.integrity_monitor.check_integrity()
                        
                        if results['modified'] or results['deleted']:
                            event = SecurityEvent(
                                timestamp=datetime.now(),
                                event_type='integrity_violation',
                                severity=ThreatLevel.HIGH,
                                source='IntegrityMonitor',
                                description=f"Обнаружены изменения: {len(results['modified'])} файлов",
                                data=results
                            )
                            self.event_handler.emit(event)
                    
                    time.sleep(self.config['monitoring']['integrity_check_interval'])
                    
                except Exception as e:
                    logger.error(f"Ошибка проверки целостности: {e}")
                    time.sleep(60)
        
        # AI анализ трафика
        def ai_analysis_loop():
            while self.active:
                try:
                    if self.security_level.value >= SecurityLevel.HIGH.value:
                        # Сбор данных трафика
                        traffic_data = self.network_monitor._collect_traffic_features()
                        
                        # Анализ на аномалии
                        if self.ai_analyzer.detect_anomalies(traffic_data):
                            event = SecurityEvent(
                                timestamp=datetime.now(),
                                event_type='traffic_anomaly',
                                severity=ThreatLevel.MEDIUM,
                                source='AIAnalyzer',
                                description='Обнаружена аномалия в трафике',
                                data=traffic_data
                            )
                            self.event_handler.emit(event)
                        
                        # Проверка на DPI
                        dpi_indicators = self.ai_analyzer.detect_dpi_attempts()
                        if dpi_indicators:
                            event = SecurityEvent(
                                timestamp=datetime.now(),
                                event_type='dpi_detected',
                                severity=ThreatLevel.HIGH,
                                source='AIAnalyzer',
                                description=f'Обнаружены попытки DPI: {len(dpi_indicators)}',
                                data={'indicators': dpi_indicators}
                            )
                            self.event_handler.emit(event)
                    
                    time.sleep(10)
                    
                except Exception as e:
                    logger.error(f"Ошибка AI анализа: {e}")
                    time.sleep(30)
        
        # Обновление статистики
        def stats_update_loop():
            while self.active:
                try:
                    # Обновление uptime
                    if self.start_time:
                        self.statistics['uptime_hours'] = (datetime.now() - self.start_time).total_seconds() / 3600
                    
                    # Подсчет событий
                    recent_events = self.event_handler.get_recent_events(1)
                    self.statistics['events_total'] = len(recent_events)
                    
                    # Подсчет заблокированных угроз
                    self.statistics['threats_blocked'] = self.killswitch._get_blocked_connections()
                    
                    time.sleep(60)
                    
                except Exception as e:
                    logger.error(f"Ошибка обновления статистики: {e}")
                    time.sleep(60)
        
        # Запуск потоков
        if self.active:
            threading.Thread(target=integrity_check_loop, daemon=True).start()
            threading.Thread(target=ai_analysis_loop, daemon=True).start()
            threading.Thread(target=stats_update_loop, daemon=True).start()
    
    def set_security_level(self, level: SecurityLevel) -> bool:
        """Установка уровня безопасности"""
        try:
            logger.info(f"Установка уровня безопасности: {level.name}")
            
            # Деактивация текущих настроек
            self._deactivate_current_level()
            
            # Активация нового уровня
            if level == SecurityLevel.OFF:
                self._set_level_off()
            elif level == SecurityLevel.MINIMAL:
                self._set_level_minimal()
            elif level == SecurityLevel.STANDARD:
                self._set_level_standard()
            elif level == SecurityLevel.ENHANCED:
                self._set_level_enhanced()
            elif level == SecurityLevel.HIGH:
                self._set_level_high()
            elif level == SecurityLevel.MAXIMUM:
                self._set_level_maximum()
            elif level == SecurityLevel.PARANOID:
                self._set_level_paranoid()
            elif level == SecurityLevel.STEALTH:
                self._set_level_stealth()
            
            self.security_level = level
            
            # Событие изменения уровня
            event = SecurityEvent(
                timestamp=datetime.now(),
                event_type='security_level_changed',
                severity=ThreatLevel.LOW,
                source='System',
                description=f'Уровень безопасности изменен на {level.name}',
                data={'level': level.value, 'name': level.name}
            )
            self.event_handler.emit(event)
            
            return True
            
        except Exception as e:
            logger.error(f"Ошибка установки уровня безопасности: {e}")
            return False
    
    def _deactivate_current_level(self):
        """Деактивация текущего уровня"""
        # Остановка всех активных компонентов
        try:
            self.killswitch.disable()
            self.dns_protection.disable()
            self.network_monitor.stop_monitoring()
            # И так далее для всех компонентов
        except:
            pass
    
    def _set_level_minimal(self):
        """Минимальный уровень - только базовый файрвол"""
        # Базовые правила файрвола
        pass
    
    def _set_level_standard(self):
        """Стандартный уровень"""
        self.killswitch.enable()
        self.dns_protection.enable()
    
    def _set_level_enhanced(self):
        """Расширенный уровень"""
        self._set_level_standard()
        self.network_monitor.start_monitoring()
        self.leak_protection.block_webrtc()
        self.leak_protection.disable_ipv6_completely()
    
    def _set_level_high(self):
        """Высокий уровень"""
        self._set_level_enhanced()
        self.ai_analyzer.train_baseline(1)
        self.geo_firewall.load_geoip_database()
        
        # Блокировка опасных стран
        for country in self.config['network']['blocked_countries']:
            self.geo_firewall.block_country(country)
    
    def _set_level_maximum(self):
        """Максимальный уровень"""
        self._set_level_high()
        self.active_defense.generate_decoy_traffic('medium')
        self.active_defense.setup_canary_tokens()
        self.anti_forensics.disable_swap()
        self.integrity_monitor.create_baseline()
    
    def _set_level_paranoid(self):
        """Параноидальный уровень - все на максимум"""
        self._set_level_maximum()
        
        # Все компоненты на максимум
        self.advanced_protection.protect_against_timing_attacks()
        self.advanced_protection.protect_against_traffic_correlation()
        self.advanced_protection.honeypot_mode()
        
        self.active_defense.generate_decoy_traffic('high')
        self.active_defense.rotate_mac_address('eth0', 300)
        
        self.quantum_protection.setup_post_quantum_crypto()
        self.side_channel_protection.protect_against_cache_timing()
        self.side_channel_protection.protect_against_power_analysis()
        
        self.anti_forensics.clear_system_logs()
        
        # Разрешаем только безопасные страны
        self.geo_firewall.allow_only_countries(self.config['network']['allowed_countries'])
    
    def _set_level_stealth(self):
        """Режим невидимости - максимальная скрытность"""
        self._set_level_paranoid()
        
        # Дополнительные меры скрытности
        self.active_defense.rotate_mac_address('eth0', 60)  # Частая ротация MAC
        self.leak_protection.setup_port_knocking([7331, 8442, 9553], 22)
        self.side_channel_protection.protect_against_electromagnetic()
        
        # Отключение всех не критических сервисов
        import subprocess
        services_to_stop = [
            'bluetooth', 'cups', 'avahi-daemon',
            'ModemManager', 'NetworkManager-wait-online'
        ]
        for service in services_to_stop:
            subprocess.run(['systemctl', 'stop', service], capture_output=True)
    
    def _set_level_off(self):
        """Отключение всей защиты"""
        pass
    
    def start(self, level: SecurityLevel = SecurityLevel.STANDARD) -> bool:
        """Запуск системы защиты"""
        try:
            logger.info("Запуск полной системы защиты...")
            
            # Запуск обработчика событий
            self.event_handler.start()
            
            # Активация системы
            self.active = True
            self.start_time = datetime.now()
            
            # Установка начального уровня
            self.set_security_level(level)
            
            # Запуск фоновых задач
            self._start_background_tasks()
            
            # Загрузка правил автоответа
            self._load_auto_response_rules()
            
            logger.info(f"Система защиты запущена на уровне {level.name}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка запуска системы: {e}")
            return False
    
    def stop(self):
        """Остановка системы"""
        try:
            logger.info("Остановка системы защиты...")
            
            # Деактивация всех компонентов
            self.set_security_level(SecurityLevel.OFF)
            
            # Остановка обработчика событий
            self.event_handler.stop()
            
            # Остановка системы
            self.active = False
            
            logger.info("Система защиты остановлена")
            
        except Exception as e:
            logger.error(f"Ошибка остановки системы: {e}")
    
    def _load_auto_response_rules(self):
        """Загрузка правил автоматического реагирования"""
        # Правило: Блокировка IP при множественных попытках подключения
        self.auto_response.add_rule(
            condition={
                'event_type': 'connection_attempt',
                'min_severity': 'MEDIUM',
                'data_contains': {'attempts': 5}
            },
            action={
                'type': 'block_ip'
            }
        )
        
        # Правило: KillSwitch при обнаружении MITM
        self.auto_response.add_rule(
            condition={
                'event_type': 'mitm_detected',
                'min_severity': 'HIGH'
            },
            action={
                'type': 'enable_killswitch'
            }
        )
        
        # Правило: Повышение безопасности при критических угрозах
        self.auto_response.add_rule(
            condition={
                'min_severity': 'CRITICAL'
            },
            action={
                'type': 'increase_security'
            }
        )
        
        # Правило: Экстренное отключение при обнаружении руткита
        self.auto_response.add_rule(
            condition={
                'event_type': 'rootkit_detected'
            },
            action={
                'type': 'emergency_shutdown'
            }
        )
        
        self.auto_response.active = self.config['response']['auto_response_enabled']
    
    def get_status(self) -> Dict[str, Any]:
        """Получение полного статуса системы"""
        return {
            'active': self.active,
            'security_level': self.security_level.name,
            'uptime': self.statistics['uptime_hours'],
            'statistics': self.statistics,
            'components': {
                'killswitch': self.killswitch.enabled,
                'dns_protection': self.dns_protection.enabled,
                'network_monitor': self.network_monitor.monitoring,
                'ai_analyzer': self.ai_analyzer.model is not None,
                'leak_protection': {
                    'webrtc_blocked': self.leak_protection.webrtc_blocked,
                    'ipv6_disabled': self.leak_protection.ipv6_disabled
                },
                'advanced_protection': {
                    'timing': self.advanced_protection.timing_protection_enabled,
                    'correlation': self.advanced_protection.correlation_protection_enabled,
                    'honeypot': self.advanced_protection.honeypot_active
                },
                'geo_firewall': {
                    'blocked_countries': list(self.geo_firewall.blocked_countries),
                    'allowed_countries': list(self.geo_firewall.allowed_countries)
                },
                'active_defense': {
                    'decoy_traffic': self.active_defense.decoy_active,
                    'mac_rotation': self.active_defense.mac_rotation_enabled,
                    'canary_tokens': len(self.active_defense.canary_tokens)
                },
                'quantum_protection': self.quantum_protection.pq_crypto_enabled,
                'forensics': {
                    'swap_disabled': self.anti_forensics.swap_disabled,
                    'memory_cleaned': self.anti_forensics.memory_cleaned
                }
            },
            'recent_events': self.event_handler.get_recent_events(1),
            'threat_level': self._calculate_threat_level()
        }
    
    def _calculate_threat_level(self) -> str:
        """Расчет текущего уровня угрозы"""
        recent_events = self.event_handler.get_recent_events(1)
        
        critical_count = sum(1 for e in recent_events if e['severity'] == 'critical')
        high_count = sum(1 for e in recent_events if e['severity'] == 'high')
        medium_count = sum(1 for e in recent_events if e['severity'] == 'medium')
        
        if critical_count > 0:
            return ThreatLevel.CRITICAL.value
        elif high_count > 2:
            return ThreatLevel.HIGH.value
        elif medium_count > 5:
            return ThreatLevel.MEDIUM.value
        elif len(recent_events) > 10:
            return ThreatLevel.LOW.value
        else:
            return ThreatLevel.NONE.value
    
    def emergency_shutdown(self):
        """Экстренное отключение всего"""
        logger.critical("ЭКСТРЕННОЕ ОТКЛЮЧЕНИЕ СИСТЕМЫ!")
        
        event = SecurityEvent(
            timestamp=datetime.now(),
            event_type='emergency_shutdown',
            severity=ThreatLevel.CRITICAL,
            source='System',
            description='Инициировано экстренное отключение',
            data={'reason': 'user_initiated'}
        )
        self.event_handler.emit(event)
        
        # Режим паники если настроено
        if self.config['response']['emergency_wipe_on_panic']:
            self.anti_forensics.enable_panic_mode()
        
        # Полная блокировка
        import subprocess
        subprocess.run(['iptables', '-P', 'INPUT', 'DROP'], capture_output=True)
        subprocess.run(['iptables', '-P', 'OUTPUT', 'DROP'], capture_output=True)
        subprocess.run(['iptables', '-F'], capture_output=True)
        
        # Отключение интерфейсов
        for iface in ['eth0', 'wlan0', 'tun0', 'wg0']:
            subprocess.run(['ip', 'link', 'set', iface, 'down'], capture_output=True)
        
        # Остановка системы
        self.stop()
        
        logger.critical("Система полностью заблокирована")
    
    def run_diagnostics(self) -> Dict[str, Any]:
        """Запуск полной диагностики системы"""
        logger.info("Запуск диагностики системы...")
        
        diagnostics = {
            'timestamp': datetime.now().isoformat(),
            'checks': {}
        }
        
        # Проверка целостности
        diagnostics['checks']['integrity'] = self.integrity_monitor.check_integrity()
        
        # Проверка на руткиты
        diagnostics['checks']['rootkits'] = self.integrity_monitor.check_rootkits()
        
        # Проверка DNS утечек
        diagnostics['checks']['dns_leaks'] = self.dns_protection.test_dns_leak()
        
        # Проверка MITM
        diagnostics['checks']['mitm'] = self.advanced_protection.detect_mitm_attempts()
        
        # Проверка DPI
        diagnostics['checks']['dpi'] = self.ai_analyzer.detect_dpi_attempts()
        
        # Статус всех компонентов
        diagnostics['checks']['components'] = self.get_status()['components']
        
        # Анализ угроз
        threat_summary = {
            'total_issues': 0,
            'critical_issues': [],
            'recommendations': []
        }
        
        # Анализ результатов
        if diagnostics['checks']['rootkits']:
            threat_summary['critical_issues'].append('Обнаружены признаки руткита')
            threat_summary['recommendations'].append('Немедленно переустановите систему')
        
        if diagnostics['checks']['integrity']['modified']:
            threat_summary['critical_issues'].append('Критические файлы изменены')
            threat_summary['recommendations'].append('Проверьте целостность системы')
        
        if diagnostics['checks']['dns_leaks']['leaked']:
            threat_summary['critical_issues'].append('Обнаружены DNS утечки')
            threat_summary['recommendations'].append('Проверьте настройки DNS')
        
        if diagnostics['checks']['mitm']:
            threat_summary['critical_issues'].append('Возможна MITM атака')
            threat_summary['recommendations'].append('Смените сеть и проверьте сертификаты')
        
        threat_summary['total_issues'] = len(threat_summary['critical_issues'])
        diagnostics['threat_summary'] = threat_summary
        
        logger.info(f"Диагностика завершена: {threat_summary['total_issues']} проблем")
        
        return diagnostics
    
    def export_config(self, path: str):
        """Экспорт конфигурации"""
        config_data = {
            'version': '1.0',
            'exported_at': datetime.now().isoformat(),
            'security_level': self.security_level.name,
            'config': self.config,
            'auto_response_rules': self.auto_response.rules,
            'statistics': self.statistics
        }
        
        with open(path, 'w') as f:
            yaml.dump(config_data, f, default_flow_style=False)
        
        logger.info(f"Конфигурация экспортирована в {path}")
    
    def import_config(self, path: str):
        """Импорт конфигурации"""
        with open(path, 'r') as f:
            config_data = yaml.safe_load(f)
        
        self.config = config_data['config']
        
        # Применение импортированных правил
        for rule in config_data.get('auto_response_rules', []):
            self.auto_response.add_rule(rule['condition'], rule['action'])
        
        # Применение уровня безопасности
        level = SecurityLevel[config_data.get('security_level', 'STANDARD')]
        self.set_security_level(level)
        
        logger.info(f"Конфигурация импортирована из {path}")


# API для внешнего управления
class FirewallAPI:
    """API для управления системой защиты"""
    
    def __init__(self, system: CompleteFirewallSystem):
        self.system = system
    
    async def get_status(self) -> Dict:
        """Получение статуса системы"""
        return self.system.get_status()
    
    async def set_security_level(self, level: str) -> Dict:
        """Установка уровня безопасности"""
        try:
            security_level = SecurityLevel[level.upper()]
            success = self.system.set_security_level(security_level)
            return {'success': success, 'level': security_level.name}
        except KeyError:
            return {'success': False, 'error': 'Invalid security level'}
    
    async def emergency_shutdown(self) -> Dict:
        """Экстренное отключение"""
        self.system.emergency_shutdown()
        return {'success': True, 'message': 'Emergency shutdown initiated'}
    
    async def run_diagnostics(self) -> Dict:
        """Запуск диагностики"""
        return self.system.run_diagnostics()
    
    async def get_events(self, hours: int = 24, severity: Optional[str] = None) -> List[Dict]:
        """Получение событий"""
        threat_level = ThreatLevel[severity.upper()] if severity else None
        return self.system.event_handler.get_recent_events(hours, threat_level)
    
    async def block_ip(self, ip: str) -> Dict:
        """Блокировка IP адреса"""
        success = self.system.killswitch.add_whitelist_ip(ip)
        return {'success': success, 'ip': ip}
    
    async def block_country(self, country_code: str) -> Dict:
        """Блокировка страны"""
        success = self.system.geo_firewall.block_country(country_code)
        return {'success': success, 'country': country_code}


# Главная функция для тестирования
def main():
    """Тестирование полной системы"""
    # Инициализация системы
    firewall = CompleteFirewallSystem()
    
    # Запуск на стандартном уровне
    if firewall.start(SecurityLevel.STANDARD):
        print("✓ Система защиты запущена")
        
        # Получение статуса
        status = firewall.get_status()
        print(f"\nТекущий статус:")
        print(f"  Уровень безопасности: {status['security_level']}")
        print(f"  Уровень угрозы: {status['threat_level']}")
        print(f"  Активные компоненты: {sum(1 for k, v in status['components'].items() if v)}")
        
        # Запуск диагностики
        print("\nЗапуск диагностики...")
        diagnostics = firewall.run_diagnostics()
        print(f"  Обнаружено проблем: {diagnostics['threat_summary']['total_issues']}")
        
        if diagnostics['threat_summary']['critical_issues']:
            print(f"  Критические проблемы:")
            for issue in diagnostics['threat_summary']['critical_issues']:
                print(f"    - {issue}")
        
        if diagnostics['threat_summary']['recommendations']:
            print(f"  Рекомендации:")
            for rec in diagnostics['threat_summary']['recommendations']:
                print(f"    - {rec}")
        
        # Тест повышения уровня безопасности
        print("\nПовышение уровня безопасности до HIGH...")
        firewall.set_security_level(SecurityLevel.HIGH)
        
        # Пауза для тестирования
        time.sleep(10)
        
        # Остановка системы
        print("\nОстановка системы...")
        firewall.stop()
        print("✓ Система остановлена")
        
    else:
        print("✗ Не удалось запустить систему")


if __name__ == "__main__":
    main()
