#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AI система мониторинга угроз для AnonShield
Использует машинное обучение для обнаружения аномалий и угроз
"""

import os
import sys
import time
import json
import pickle
import threading
import logging
import hashlib
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from collections import deque, defaultdict
from enum import Enum, auto
import warnings
warnings.filterwarnings('ignore')

# Импорт ML библиотек
try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.decomposition import PCA
    from sklearn.cluster import DBSCAN
    from sklearn.neighbors import LocalOutlierFactor
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logging.warning("scikit-learn не установлен. ML функции будут ограничены")

# Импорт библиотек для мониторинга
try:
    import psutil
    import netifaces
    from scapy.all import sniff, IP, TCP, UDP, DNS, ARP
    MONITORING_AVAILABLE = True
except ImportError:
    MONITORING_AVAILABLE = False
    logging.warning("Библиотеки мониторинга не установлены")

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ThreatType(Enum):
    """Типы угроз"""
    NORMAL = auto()
    PORT_SCAN = auto()
    DDoS_ATTACK = auto()
    DNS_LEAK = auto()
    MITM_ATTEMPT = auto()
    MALWARE_ACTIVITY = auto()
    DATA_EXFILTRATION = auto()
    BRUTE_FORCE = auto()
    SUSPICIOUS_PROCESS = auto()
    ROOTKIT_BEHAVIOR = auto()
    TIMING_ATTACK = auto()
    SIDE_CHANNEL = auto()
    FINGERPRINTING = auto()
    CORRELATION_ATTACK = auto()


class ThreatSeverity(Enum):
    """Уровни серьезности угроз"""
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


@dataclass
class NetworkFlow:
    """Сетевой поток для анализа"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packets_count: int = 0
    bytes_count: int = 0
    duration: float = 0
    flags: List[str] = field(default_factory=list)
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    
    def to_features(self) -> np.ndarray:
        """Преобразование в вектор признаков для ML"""
        features = [
            hash(self.src_ip) % 1000000,  # Хэш IP источника
            hash(self.dst_ip) % 1000000,  # Хэш IP назначения
            self.src_port,
            self.dst_port,
            1 if self.protocol == 'TCP' else 0,
            1 if self.protocol == 'UDP' else 0,
            self.packets_count,
            self.bytes_count,
            self.duration,
            len(self.flags),
            1 if 'SYN' in self.flags else 0,
            1 if 'ACK' in self.flags else 0,
            1 if 'FIN' in self.flags else 0,
            1 if 'RST' in self.flags else 0,
            self.bytes_count / (self.packets_count + 1),  # Средний размер пакета
            self.packets_count / (self.duration + 1)  # Частота пакетов
        ]
        return np.array(features)


@dataclass
class ThreatDetection:
    """Обнаруженная угроза"""
    threat_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    timestamp: datetime
    source: str
    target: Optional[str]
    description: str
    indicators: Dict[str, Any]
    confidence: float  # 0.0 - 1.0
    recommendations: List[str]
    raw_data: Optional[Any] = None
    
    def to_dict(self) -> Dict:
        """Преобразование в словарь"""
        return {
            'threat_id': self.threat_id,
            'threat_type': self.threat_type.name,
            'severity': self.severity.name,
            'timestamp': self.timestamp.isoformat(),
            'source': self.source,
            'target': self.target,
            'description': self.description,
            'indicators': self.indicators,
            'confidence': self.confidence,
            'recommendations': self.recommendations
        }


class BehaviorProfile:
    """Профиль нормального поведения системы"""
    
    def __init__(self):
        self.metrics = defaultdict(list)
        self.baselines = {}
        self.thresholds = {}
        self.last_update = datetime.now()
        
    def update(self, metrics: Dict[str, float]):
        """Обновление метрик поведения"""
        for key, value in metrics.items():
            self.metrics[key].append(value)
            
            # Хранить только последние 1000 значений
            if len(self.metrics[key]) > 1000:
                self.metrics[key] = self.metrics[key][-1000:]
        
        self.last_update = datetime.now()
        self._recalculate_baselines()
    
    def _recalculate_baselines(self):
        """Пересчет базовых линий"""
        for key, values in self.metrics.items():
            if len(values) >= 10:
                self.baselines[key] = {
                    'mean': np.mean(values),
                    'std': np.std(values),
                    'min': np.min(values),
                    'max': np.max(values),
                    'percentile_95': np.percentile(values, 95)
                }
                
                # Динамические пороги
                self.thresholds[key] = {
                    'warning': self.baselines[key]['mean'] + 2 * self.baselines[key]['std'],
                    'critical': self.baselines[key]['mean'] + 3 * self.baselines[key]['std']
                }
    
    def is_anomaly(self, metric: str, value: float) -> Tuple[bool, float]:
        """Проверка на аномалию"""
        if metric not in self.baselines:
            return False, 0.0
        
        baseline = self.baselines[metric]
        deviation = abs(value - baseline['mean']) / (baseline['std'] + 0.001)
        
        # Z-score > 3 считается аномалией
        is_anomaly = deviation > 3
        confidence = min(1.0, deviation / 5.0)
        
        return is_anomaly, confidence


class MLDetector:
    """Детектор угроз на основе машинного обучения"""
    
    def __init__(self, model_path: Optional[str] = None):
        self.model_path = Path(model_path) if model_path else Path.home() / '.anonshield/ml_models'
        self.model_path.mkdir(parents=True, exist_ok=True)
        
        self.models = {}
        self.scalers = {}
        self.is_trained = False
        
        if SKLEARN_AVAILABLE:
            self._init_models()
            self._load_models()
    
    def _init_models(self):
        """Инициализация ML моделей"""
        # Isolation Forest для обнаружения аномалий
        self.models['isolation_forest'] = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100
        )
        
        # Local Outlier Factor
        self.models['lof'] = LocalOutlierFactor(
            n_neighbors=20,
            contamination=0.1,
            novelty=True
        )
        
        # Random Forest для классификации угроз
        self.models['threat_classifier'] = RandomForestClassifier(
            n_estimators=100,
            random_state=42
        )
        
        # DBSCAN для кластеризации поведения
        self.models['behavior_clustering'] = DBSCAN(
            eps=0.3,
            min_samples=10
        )
        
        # Scaler для нормализации данных
        self.scalers['standard'] = StandardScaler()
        
        # PCA для снижения размерности
        self.models['pca'] = PCA(n_components=10)
    
    def _load_models(self):
        """Загрузка сохраненных моделей"""
        try:
            for model_name in self.models.keys():
                model_file = self.model_path / f"{model_name}.pkl"
                if model_file.exists():
                    self.models[model_name] = joblib.load(model_file)
                    logger.info(f"Модель {model_name} загружена")
            
            # Загрузка scalers
            scaler_file = self.model_path / "scalers.pkl"
            if scaler_file.exists():
                self.scalers = joblib.load(scaler_file)
            
            self.is_trained = (self.model_path / "trained.flag").exists()
            
        except Exception as e:
            logger.error(f"Ошибка загрузки моделей: {e}")
    
    def save_models(self):
        """Сохранение моделей"""
        try:
            for model_name, model in self.models.items():
                model_file = self.model_path / f"{model_name}.pkl"
                joblib.dump(model, model_file)
            
            # Сохранение scalers
            joblib.dump(self.scalers, self.model_path / "scalers.pkl")
            
            # Флаг обученности
            if self.is_trained:
                (self.model_path / "trained.flag").touch()
            
            logger.info("Модели сохранены")
            
        except Exception as e:
            logger.error(f"Ошибка сохранения моделей: {e}")
    
    def train(self, training_data: np.ndarray, labels: Optional[np.ndarray] = None):
        """Обучение моделей"""
        if not SKLEARN_AVAILABLE:
            return
        
        try:
            # Нормализация данных
            X_scaled = self.scalers['standard'].fit_transform(training_data)
            
            # Обучение Isolation Forest
            self.models['isolation_forest'].fit(X_scaled)
            
            # Обучение LOF
            self.models['lof'].fit(X_scaled)
            
            # Обучение классификатора (если есть метки)
            if labels is not None:
                self.models['threat_classifier'].fit(X_scaled, labels)
            
            # PCA
            self.models['pca'].fit(X_scaled)
            
            self.is_trained = True
            self.save_models()
            
            logger.info("Модели обучены успешно")
            
        except Exception as e:
            logger.error(f"Ошибка обучения моделей: {e}")
    
    def predict_anomaly(self, features: np.ndarray) -> Tuple[bool, float]:
        """Предсказание аномалии"""
        if not SKLEARN_AVAILABLE or not self.is_trained:
            return False, 0.0
        
        try:
            # Нормализация
            X_scaled = self.scalers['standard'].transform(features.reshape(1, -1))
            
            # Isolation Forest
            if_prediction = self.models['isolation_forest'].predict(X_scaled)[0]
            if_score = self.models['isolation_forest'].score_samples(X_scaled)[0]
            
            # LOF
            lof_prediction = self.models['lof'].predict(X_scaled)[0]
            
            # Комбинированное решение
            is_anomaly = (if_prediction == -1) or (lof_prediction == -1)
            
            # Confidence на основе score
            confidence = abs(if_score) if is_anomaly else 0.0
            confidence = min(1.0, confidence)
            
            return is_anomaly, confidence
            
        except Exception as e:
            logger.error(f"Ошибка предсказания: {e}")
            return False, 0.0
    
    def classify_threat(self, features: np.ndarray) -> Tuple[ThreatType, float]:
        """Классификация типа угрозы"""
        if not SKLEARN_AVAILABLE or not self.is_trained:
            return ThreatType.NORMAL, 0.0
        
        try:
            X_scaled = self.scalers['standard'].transform(features.reshape(1, -1))
            
            if 'threat_classifier' in self.models:
                prediction = self.models['threat_classifier'].predict(X_scaled)[0]
                probabilities = self.models['threat_classifier'].predict_proba(X_scaled)[0]
                confidence = max(probabilities)
                
                # Маппинг предсказания на ThreatType
                threat_map = {
                    0: ThreatType.NORMAL,
                    1: ThreatType.PORT_SCAN,
                    2: ThreatType.DDoS_ATTACK,
                    3: ThreatType.DNS_LEAK,
                    4: ThreatType.MITM_ATTEMPT,
                    5: ThreatType.MALWARE_ACTIVITY
                }
                
                threat_type = threat_map.get(prediction, ThreatType.NORMAL)
                return threat_type, confidence
            
            return ThreatType.NORMAL, 0.0
            
        except Exception as e:
            logger.error(f"Ошибка классификации: {e}")
            return ThreatType.NORMAL, 0.0


class NetworkAnalyzer:
    """Анализатор сетевого трафика"""
    
    def __init__(self):
        self.flows = {}
        self.packet_buffer = deque(maxlen=10000)
        self.dns_queries = deque(maxlen=1000)
        self.arp_cache = {}
        self.port_scan_tracker = defaultdict(set)
        self.syn_flood_tracker = defaultdict(int)
        
    def analyze_packet(self, packet) -> Optional[ThreatDetection]:
        """Анализ отдельного пакета"""
        threat = None
        
        try:
            # Добавление в буфер
            self.packet_buffer.append(packet)
            
            # Анализ IP пакетов
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                
                # Проверка на сканирование портов
                if TCP in packet:
                    dst_port = packet[TCP].dport
                    flags = packet[TCP].flags
                    
                    # SYN сканирование
                    if flags == 'S':
                        self.port_scan_tracker[src_ip].add(dst_port)
                        
                        if len(self.port_scan_tracker[src_ip]) > 20:
                            threat = self._create_port_scan_threat(src_ip, dst_ip)
                    
                    # SYN flood
                    if flags == 'S':
                        self.syn_flood_tracker[src_ip] += 1
                        
                        if self.syn_flood_tracker[src_ip] > 100:
                            threat = self._create_syn_flood_threat(src_ip, dst_ip)
                
                # DNS анализ
                if DNS in packet:
                    if packet.haslayer(DNS) and packet[DNS].qr == 0:
                        query = packet[DNS].qd.qname.decode() if packet[DNS].qd else ""
                        self.dns_queries.append({
                            'query': query,
                            'src': src_ip,
                            'timestamp': datetime.now()
                        })
                        
                        # Проверка на DNS утечки
                        threat = self._check_dns_leak(query, src_ip)
                
                # ARP анализ
                if ARP in packet:
                    threat = self._analyze_arp(packet)
            
        except Exception as e:
            logger.debug(f"Ошибка анализа пакета: {e}")
        
        return threat
    
    def _create_port_scan_threat(self, src_ip: str, dst_ip: str) -> ThreatDetection:
        """Создание угрозы сканирования портов"""
        return ThreatDetection(
            threat_id=hashlib.md5(f"{src_ip}{time.time()}".encode()).hexdigest()[:8],
            threat_type=ThreatType.PORT_SCAN,
            severity=ThreatSeverity.MEDIUM,
            timestamp=datetime.now(),
            source=src_ip,
            target=dst_ip,
            description=f"Обнаружено сканирование портов с {src_ip}",
            indicators={
                'ports_scanned': len(self.port_scan_tracker[src_ip]),
                'scan_pattern': 'sequential' if self._is_sequential_scan(src_ip) else 'random'
            },
            confidence=0.85,
            recommendations=[
                "Заблокировать IP источника",
                "Проверить правила файрвола",
                "Включить режим stealth для портов"
            ]
        )
    
    def _create_syn_flood_threat(self, src_ip: str, dst_ip: str) -> ThreatDetection:
        """Создание угрозы SYN flood"""
        return ThreatDetection(
            threat_id=hashlib.md5(f"{src_ip}{time.time()}".encode()).hexdigest()[:8],
            threat_type=ThreatType.DDoS_ATTACK,
            severity=ThreatSeverity.HIGH,
            timestamp=datetime.now(),
            source=src_ip,
            target=dst_ip,
            description=f"Обнаружена SYN flood атака с {src_ip}",
            indicators={
                'syn_packets': self.syn_flood_tracker[src_ip],
                'rate': self.syn_flood_tracker[src_ip] / 10  # пакетов в секунду
            },
            confidence=0.90,
            recommendations=[
                "Немедленно заблокировать IP",
                "Включить SYN cookies",
                "Увеличить backlog очереди"
            ]
        )
    
    def _check_dns_leak(self, query: str, src_ip: str) -> Optional[ThreatDetection]:
        """Проверка DNS утечек"""
        # Список подозрительных DNS запросов
        suspicious_domains = [
            'whoami.akamai.net',
            'myip.opendns.com',
            'ifconfig.me',
            'ipinfo.io',
            'whatismyipaddress.com'
        ]
        
        for domain in suspicious_domains:
            if domain in query.lower():
                return ThreatDetection(
                    threat_id=hashlib.md5(f"{query}{time.time()}".encode()).hexdigest()[:8],
                    threat_type=ThreatType.DNS_LEAK,
                    severity=ThreatSeverity.MEDIUM,
                    timestamp=datetime.now(),
                    source=src_ip,
                    target=query,
                    description=f"Обнаружена потенциальная DNS утечка: {query}",
                    indicators={
                        'query': query,
                        'leak_type': 'ip_check'
                    },
                    confidence=0.75,
                    recommendations=[
                        "Проверить настройки DNS",
                        "Включить DNSCrypt или DoH",
                        "Использовать только безопасные DNS серверы"
                    ]
                )
        
        return None
    
    def _analyze_arp(self, packet) -> Optional[ThreatDetection]:
        """Анализ ARP пакетов на MITM"""
        if packet[ARP].op == 2:  # ARP reply
            src_mac = packet[ARP].hwsrc
            src_ip = packet[ARP].psrc
            
            # Проверка на ARP spoofing
            if src_ip in self.arp_cache:
                if self.arp_cache[src_ip] != src_mac:
                    return ThreatDetection(
                        threat_id=hashlib.md5(f"{src_ip}{time.time()}".encode()).hexdigest()[:8],
                        threat_type=ThreatType.MITM_ATTEMPT,
                        severity=ThreatSeverity.CRITICAL,
                        timestamp=datetime.now(),
                        source=src_mac,
                        target=src_ip,
                        description=f"Обнаружена попытка ARP spoofing для {src_ip}",
                        indicators={
                            'original_mac': self.arp_cache[src_ip],
                            'spoofed_mac': src_mac
                        },
                        confidence=0.95,
                        recommendations=[
                            "КРИТИЧНО: Возможна MITM атака!",
                            "Немедленно отключиться от сети",
                            "Использовать статические ARP записи",
                            "Проверить сертификаты HTTPS"
                        ]
                    )
            
            self.arp_cache[src_ip] = src_mac
        
        return None
    
    def _is_sequential_scan(self, src_ip: str) -> bool:
        """Проверка на последовательное сканирование"""
        ports = sorted(list(self.port_scan_tracker[src_ip]))
        if len(ports) < 3:
            return False
        
        # Проверка на последовательность
        diffs = [ports[i+1] - ports[i] for i in range(len(ports)-1)]
        return all(d == 1 for d in diffs[:5])  # Проверяем первые 5 разниц


class ProcessMonitor:
    """Мониторинг процессов системы"""
    
    def __init__(self):
        self.baseline_processes = set()
        self.suspicious_processes = []
        self.process_behaviors = {}
        
    def create_baseline(self):
        """Создание базовой линии процессов"""
        if not psutil:
            return
        
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
            try:
                proc_info = proc.info
                self.baseline_processes.add(proc_info['name'])
            except:
                pass
        
        logger.info(f"Базовая линия: {len(self.baseline_processes)} процессов")
    
    def check_suspicious_process(self, proc_info: Dict) -> Optional[ThreatDetection]:
        """Проверка процесса на подозрительность"""
        threat = None
        indicators = {}
        
        # Признаки подозрительности
        suspicious_names = [
            'nc', 'netcat', 'nmap', 'tcpdump', 'wireshark',
            'meterpreter', 'mimikatz', 'backdoor', 'keylogger'
        ]
        
        suspicious_paths = [
            '/tmp/', '/var/tmp/', '/dev/shm/',
            '/.hidden/', '/usr/local/bin/'
        ]
        
        suspicious_network_commands = [
            'reverse', 'bind', 'shell', 'tunnel',
            'proxy', 'socks', 'vpn'
        ]
        
        proc_name = proc_info.get('name', '').lower()
        proc_exe = proc_info.get('exe', '').lower()
        proc_cmdline = ' '.join(proc_info.get('cmdline', [])).lower()
        
        # Проверка имени
        for susp_name in suspicious_names:
            if susp_name in proc_name:
                indicators['suspicious_name'] = susp_name
        
        # Проверка пути
        for susp_path in suspicious_paths:
            if susp_path in proc_exe:
                indicators['suspicious_path'] = susp_path
        
        # Проверка командной строки
        for susp_cmd in suspicious_network_commands:
            if susp_cmd in proc_cmdline:
                indicators['suspicious_command'] = susp_cmd
        
        # Проверка на скрытые процессы
        if proc_name.startswith('.'):
            indicators['hidden_process'] = True
        
        # Проверка на процессы не из baseline
        if proc_name not in self.baseline_processes:
            indicators['not_in_baseline'] = True
        
        # Создание угрозы если есть индикаторы
        if indicators:
            severity = ThreatSeverity.LOW
            
            if len(indicators) >= 3:
                severity = ThreatSeverity.HIGH
            elif len(indicators) >= 2:
                severity = ThreatSeverity.MEDIUM
            
            threat = ThreatDetection(
                threat_id=hashlib.md5(f"{proc_name}{time.time()}".encode()).hexdigest()[:8],
                threat_type=ThreatType.SUSPICIOUS_PROCESS,
                severity=severity,
                timestamp=datetime.now(),
                source=f"PID: {proc_info.get('pid')}",
                target=proc_name,
                description=f"Обнаружен подозрительный процесс: {proc_name}",
                indicators=indicators,
                confidence=len(indicators) * 0.25,
                recommendations=[
                    f"Проверить процесс PID {proc_info.get('pid')}",
                    "Проанализировать сетевые соединения процесса",
                    "Рассмотреть возможность завершения процесса"
                ]
            )
        
        return threat
    
    def monitor_process_behavior(self, pid: int) -> Dict[str, Any]:
        """Мониторинг поведения процесса"""
        if not psutil:
            return {}
        
        try:
            proc = psutil.Process(pid)
            
            behavior = {
                'cpu_percent': proc.cpu_percent(interval=1),
                'memory_percent': proc.memory_percent(),
                'num_threads': proc.num_threads(),
                'num_fds': proc.num_fds() if hasattr(proc, 'num_fds') else 0,
                'connections': len(proc.connections()),
                'io_counters': proc.io_counters()._asdict() if hasattr(proc, 'io_counters') else {},
                'create_time': proc.create_time()
            }
            
            # Сохранение истории поведения
            if pid not in self.process_behaviors:
                self.process_behaviors[pid] = deque(maxlen=100)
            
            self.process_behaviors[pid].append(behavior)
            
            return behavior
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return {}


class AIThreatMonitor:
    """Главный класс AI мониторинга угроз"""
    
    def __init__(self, config_path: Optional[str] = None):
        self.config_path = Path(config_path) if config_path else Path.home() / '.anonshield/ai_config.json'
        self.config = self._load_config()
        
        # Компоненты мониторинга
        self.ml_detector = MLDetector()
        self.network_analyzer = NetworkAnalyzer()
        self.process_monitor = ProcessMonitor()
        self.behavior_profile = BehaviorProfile()
        
        # Состояние
        self.active = False
        self.threat_level = 0  # 0-100
        self.detected_threats = deque(maxlen=1000)
        self.statistics = {
            'packets_analyzed': 0,
            'threats_detected': 0,
            'anomalies_found': 0,
            'false_positives': 0
        }
        
        # Потоки мониторинга
        self.monitor_threads = []
        self.packet_sniffer = None
        
        # Обработчики угроз
        self.threat_handlers = []
        
        logger.info("AI монитор угроз инициализирован")
    
    def _load_config(self) -> Dict:
        """Загрузка конфигурации"""
        default_config = {
            'monitoring': {
                'network_interface': 'any',
                'packet_count': 0,  # 0 = бесконечно
                'packet_timeout': 10,
                'process_check_interval': 30,
                'behavior_update_interval': 60
            },
            'ml': {
                'auto_train': True,
                'training_samples': 10000,
                'anomaly_threshold': 0.7,
                'retrain_interval': 3600
            },
            'threats': {
                'auto_block': True,
                'notification_threshold': 'MEDIUM',
                'max_threat_level': 100
            },
            'performance': {
                'max_cpu_percent': 25,
                'max_memory_mb': 500,
                'packet_buffer_size': 10000
            }
        }
        
        if self.config_path.exists():
            try:
                with open(self.config_path, 'r') as f:
                    loaded_config = json.load(f)
                    # Объединение с дефолтным конфигом
                    def merge_dicts(d1, d2):
                        for k, v in d2.items():
                            if k in d1 and isinstance(d1[k], dict) and isinstance(v, dict):
                                merge_dicts(d1[k], v)
                            else:
                                d1[k] = v
                    merge_dicts(default_config, loaded_config)
            except Exception as e:
                logger.error(f"Ошибка загрузки конфига: {e}")
        
        return default_config
    
    def save_config(self):
        """Сохранение конфигурации"""
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_path, 'w') as f:
                json.dump(self.config, f, indent=2)
            logger.info("Конфигурация сохранена")
        except Exception as e:
            logger.error(f"Ошибка сохранения конфига: {e}")
    
    def start(self):
        """Запуск мониторинга"""
        if self.active:
            logger.warning("Мониторинг уже запущен")
            return
        
        logger.info("Запуск AI мониторинга угроз...")
        self.active = True
        
        # Создание базовых линий
        self.process_monitor.create_baseline()
        self._collect_behavior_baseline()
        
        # Запуск потоков мониторинга
        threads = [
            threading.Thread(target=self._network_monitor_loop, daemon=True),
            threading.Thread(target=self._process_monitor_loop, daemon=True),
            threading.Thread(target=self._behavior_monitor_loop, daemon=True),
            threading.Thread(target=self._ml_training_loop, daemon=True)
        ]
        
        for thread in threads:
            thread.start()
            self.monitor_threads.append(thread)
        
        logger.info("AI мониторинг запущен")
    
    def stop(self):
        """Остановка мониторинга"""
        logger.info("Остановка AI мониторинга...")
        self.active = False
        
        # Остановка сниффера
        if self.packet_sniffer:
            try:
                self.packet_sniffer.stop()
            except:
                pass
        
        # Ожидание завершения потоков
        for thread in self.monitor_threads:
            thread.join(timeout=5)
        
        # Сохранение моделей и конфига
        self.ml_detector.save_models()
        self.save_config()
        
        logger.info("AI мониторинг остановлен")
    
    def _collect_behavior_baseline(self):
        """Сбор базовой линии поведения"""
        logger.info("Сбор базовой линии поведения системы...")
        
        for _ in range(60):  # 60 секунд сбора
            if not self.active:
                break
            
            metrics = self._collect_system_metrics()
            self.behavior_profile.update(metrics)
            time.sleep(1)
        
        logger.info("Базовая линия поведения собрана")
    
    def _collect_system_metrics(self) -> Dict[str, float]:
        """Сбор метрик системы"""
        metrics = {}
        
        if psutil:
            metrics['cpu_percent'] = psutil.cpu_percent()
            metrics['memory_percent'] = psutil.virtual_memory().percent
            metrics['disk_io_read'] = psutil.disk_io_counters().read_bytes if hasattr(psutil.disk_io_counters(), 'read_bytes') else 0
            metrics['disk_io_write'] = psutil.disk_io_counters().write_bytes if hasattr(psutil.disk_io_counters(), 'write_bytes') else 0
            metrics['network_bytes_sent'] = psutil.net_io_counters().bytes_sent
            metrics['network_bytes_recv'] = psutil.net_io_counters().bytes_recv
            metrics['connections_count'] = len(psutil.net_connections())
            metrics['process_count'] = len(psutil.pids())
        
        return metrics
    
    def _network_monitor_loop(self):
        """Цикл мониторинга сети"""
        if not MONITORING_AVAILABLE:
            logger.warning("Библиотеки мониторинга недоступны")
            return
        
        while self.active:
            try:
                # Запуск сниффера
                self.packet_sniffer = sniff(
                    iface=self.config['monitoring']['network_interface'],
                    prn=self._process_packet,
                    count=self.config['monitoring']['packet_count'],
                    timeout=self.config['monitoring']['packet_timeout'],
                    store=False
                )
                
            except Exception as e:
                logger.error(f"Ошибка сниффера: {e}")
                time.sleep(5)
    
    def _process_packet(self, packet):
        """Обработка перехваченного пакета"""
        try:
            self.statistics['packets_analyzed'] += 1
            
            # Анализ пакета
            threat = self.network_analyzer.analyze_packet(packet)
            
            if threat:
                self._handle_threat(threat)
            
            # ML анализ если достаточно данных
            if len(self.network_analyzer.packet_buffer) >= 100:
                features = self._extract_network_features()
                is_anomaly, confidence = self.ml_detector.predict_anomaly(features)
                
                if is_anomaly:
                    self.statistics['anomalies_found'] += 1
                    self._handle_anomaly(features, confidence)
            
        except Exception as e:
            logger.debug(f"Ошибка обработки пакета: {e}")
    
    def _process_monitor_loop(self):
        """Цикл мониторинга процессов"""
        while self.active:
            try:
                if psutil:
                    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
                        try:
                            proc_info = proc.info
                            
                            # Проверка на подозрительность
                            threat = self.process_monitor.check_suspicious_process(proc_info)
                            if threat:
                                self._handle_threat(threat)
                            
                            # Мониторинг поведения
                            behavior = self.process_monitor.monitor_process_behavior(proc_info['pid'])
                            
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
                
                time.sleep(self.config['monitoring']['process_check_interval'])
                
            except Exception as e:
                logger.error(f"Ошибка мониторинга процессов: {e}")
                time.sleep(10)
    
    def _behavior_monitor_loop(self):
        """Цикл мониторинга поведения"""
        while self.active:
            try:
                # Сбор метрик
                metrics = self._collect_system_metrics()
                
                # Обновление профиля
                self.behavior_profile.update(metrics)
                
                # Проверка на аномалии
                for metric, value in metrics.items():
                    is_anomaly, confidence = self.behavior_profile.is_anomaly(metric, value)
                    
                    if is_anomaly:
                        threat = ThreatDetection(
                            threat_id=hashlib.md5(f"{metric}{time.time()}".encode()).hexdigest()[:8],
                            threat_type=ThreatType.SUSPICIOUS_PROCESS,
                            severity=ThreatSeverity.LOW if confidence < 0.7 else ThreatSeverity.MEDIUM,
                            timestamp=datetime.now(),
                            source="System",
                            target=metric,
                            description=f"Аномальное значение {metric}: {value}",
                            indicators={'metric': metric, 'value': value, 'baseline': self.behavior_profile.baselines.get(metric, {})},
                            confidence=confidence,
                            recommendations=["Проверить системную активность", "Проанализировать процессы"]
                        )
                        self._handle_threat(threat)
                
                time.sleep(self.config['monitoring']['behavior_update_interval'])
                
            except Exception as e:
                logger.error(f"Ошибка мониторинга поведения: {e}")
                time.sleep(30)
    
    def _ml_training_loop(self):
        """Цикл переобучения ML моделей"""
        while self.active:
            try:
                if self.config['ml']['auto_train']:
                    # Сбор данных для обучения
                    training_data = self._collect_training_data()
                    
                    if len(training_data) >= self.config['ml']['training_samples']:
                        logger.info("Переобучение ML моделей...")
                        self.ml_detector.train(np.array(training_data))
                
                time.sleep(self.config['ml']['retrain_interval'])
                
            except Exception as e:
                logger.error(f"Ошибка обучения ML: {e}")
                time.sleep(300)
    
    def _extract_network_features(self) -> np.ndarray:
        """Извлечение признаков из сетевого трафика"""
        features = []
        
        # Статистика по пакетам
        packet_sizes = [len(p) if hasattr(p, '__len__') else 0 for p in list(self.network_analyzer.packet_buffer)[-100:]]
        
        features.extend([
            np.mean(packet_sizes) if packet_sizes else 0,
            np.std(packet_sizes) if packet_sizes else 0,
            np.min(packet_sizes) if packet_sizes else 0,
            np.max(packet_sizes) if packet_sizes else 0,
            len(self.network_analyzer.flows),
            len(self.network_analyzer.dns_queries),
            len(self.network_analyzer.arp_cache),
            sum(len(ports) for ports in self.network_analyzer.port_scan_tracker.values()),
            sum(self.network_analyzer.syn_flood_tracker.values())
        ])
        
        # Дополнение до нужного размера
        while len(features) < 16:
            features.append(0)
        
        return np.array(features[:16])
    
    def _collect_training_data(self) -> List[np.ndarray]:
        """Сбор данных для обучения"""
        training_data = []
        
        # Собираем последние сетевые features
        for _ in range(min(100, len(self.network_analyzer.packet_buffer))):
            features = self._extract_network_features()
            training_data.append(features)
        
        return training_data
    
    def _handle_threat(self, threat: ThreatDetection):
        """Обработка обнаруженной угрозы"""
        # Добавление в историю
        self.detected_threats.append(threat)
        self.statistics['threats_detected'] += 1
        
        # Обновление уровня угрозы
        severity_weight = {
            ThreatSeverity.INFO: 1,
            ThreatSeverity.LOW: 5,
            ThreatSeverity.MEDIUM: 15,
            ThreatSeverity.HIGH: 30,
            ThreatSeverity.CRITICAL: 50
        }
        
        self.threat_level = min(
            self.config['threats']['max_threat_level'],
            self.threat_level + severity_weight.get(threat.severity, 0)
        )
        
        # Логирование
        logger.warning(f"УГРОЗА [{threat.severity.name}]: {threat.description}")
        
        # Вызов обработчиков
        for handler in self.threat_handlers:
            try:
                handler(threat)
            except Exception as e:
                logger.error(f"Ошибка обработчика угрозы: {e}")
        
        # Автоматические действия
        if self.config['threats']['auto_block'] and threat.severity.value >= ThreatSeverity.HIGH.value:
            self._auto_block_threat(threat)
    
    def _handle_anomaly(self, features: np.ndarray, confidence: float):
        """Обработка обнаруженной аномалии"""
        # Попытка классифицировать угрозу
        threat_type, threat_confidence = self.ml_detector.classify_threat(features)
        
        if threat_type != ThreatType.NORMAL:
            threat = ThreatDetection(
                threat_id=hashlib.md5(f"anomaly{time.time()}".encode()).hexdigest()[:8],
                threat_type=threat_type,
                severity=ThreatSeverity.MEDIUM if confidence > 0.8 else ThreatSeverity.LOW,
                timestamp=datetime.now(),
                source="ML Detector",
                target="Network",
                description=f"ML обнаружил аномалию типа {threat_type.name}",
                indicators={'features': features.tolist(), 'anomaly_score': confidence},
                confidence=confidence * threat_confidence,
                recommendations=["Проверить сетевую активность", "Проанализировать логи"]
            )
            self._handle_threat(threat)
    
    def _auto_block_threat(self, threat: ThreatDetection):
        """Автоматическая блокировка угрозы"""
        logger.info(f"Автоблокировка угрозы: {threat.threat_id}")
        
        # Блокировка через iptables если есть IP
        if threat.source and '.' in threat.source:  # Простая проверка на IP
            try:
                import subprocess
                subprocess.run(['iptables', '-A', 'INPUT', '-s', threat.source, '-j', 'DROP'], 
                             capture_output=True, check=False)
                logger.info(f"IP {threat.source} заблокирован")
            except Exception as e:
                logger.error(f"Ошибка блокировки IP: {e}")
    
    def register_threat_handler(self, handler: callable):
        """Регистрация обработчика угроз"""
        self.threat_handlers.append(handler)
    
    def get_threat_level(self) -> int:
        """Получение текущего уровня угрозы"""
        # Снижение уровня со временем
        if self.threat_level > 0:
            self.threat_level = max(0, self.threat_level - 0.1)
        
        return int(self.threat_level)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Получение статистики"""
        return {
            'threat_level': self.get_threat_level(),
            'statistics': self.statistics,
            'recent_threats': [t.to_dict() for t in list(self.detected_threats)[-10:]],
            'network_flows': len(self.network_analyzer.flows),
            'monitored_processes': len(self.process_monitor.process_behaviors),
            'ml_trained': self.ml_detector.is_trained
        }
    
    def get_threat_report(self) -> Dict[str, Any]:
        """Получение полного отчета об угрозах"""
        # Группировка угроз по типам
        threat_by_type = defaultdict(list)
        for threat in self.detected_threats:
            threat_by_type[threat.threat_type.name].append(threat.to_dict())
        
        # Группировка по серьезности  
        threat_by_severity = defaultdict(int)
        for threat in self.detected_threats:
            threat_by_severity[threat.severity.name] += 1
        
        return {
            'summary': {
                'total_threats': len(self.detected_threats),
                'current_threat_level': self.get_threat_level(),
                'critical_threats': threat_by_severity.get('CRITICAL', 0),
                'high_threats': threat_by_severity.get('HIGH', 0)
            },
            'by_type': dict(threat_by_type),
            'by_severity': dict(threat_by_severity),
            'timeline': self._generate_threat_timeline(),
            'recommendations': self._generate_recommendations()
        }
    
    def _generate_threat_timeline(self) -> List[Dict]:
        """Генерация временной линии угроз"""
        timeline = []
        
        # Группировка по часам
        hourly_threats = defaultdict(list)
        for threat in self.detected_threats:
            hour = threat.timestamp.replace(minute=0, second=0, microsecond=0)
            hourly_threats[hour].append(threat)
        
        for hour, threats in sorted(hourly_threats.items()):
            timeline.append({
                'hour': hour.isoformat(),
                'count': len(threats),
                'severity_max': max(t.severity.value for t in threats),
                'types': list(set(t.threat_type.name for t in threats))
            })
        
        return timeline
    
    def _generate_recommendations(self) -> List[str]:
        """Генерация рекомендаций по безопасности"""
        recommendations = []
        
        threat_count = len(self.detected_threats)
        threat_level = self.get_threat_level()
        
        if threat_level > 75:
            recommendations.append("КРИТИЧНО: Рекомендуется немедленное отключение от сети")
            recommendations.append("Запустить полное сканирование системы на вирусы")
            recommendations.append("Проверить целостность системных файлов")
        elif threat_level > 50:
            recommendations.append("Повысить уровень безопасности файрвола")
            recommendations.append("Включить режим мониторинга всех соединений")
            recommendations.append("Проверить логи на подозрительную активность")
        elif threat_level > 25:
            recommendations.append("Обновить правила файрвола")
            recommendations.append("Проверить список запущенных процессов")
            recommendations.append("Убедиться в актуальности антивирусных баз")
        
        # Специфичные рекомендации по типам угроз
        threat_types = set(t.threat_type for t in self.detected_threats)
        
        if ThreatType.DNS_LEAK in threat_types:
            recommendations.append("Настроить DNSCrypt или DNS-over-HTTPS")
        
        if ThreatType.PORT_SCAN in threat_types:
            recommendations.append("Включить stealth режим для всех портов")
        
        if ThreatType.MITM_ATTEMPT in threat_types:
            recommendations.append("Использовать только защищенные VPN соединения")
            recommendations.append("Проверить SSL сертификаты важных сайтов")
        
        return recommendations


# Пример использования
def main():
    """Тестирование AI монитора"""
    monitor = AIThreatMonitor()
    
    # Регистрация обработчика угроз
    def threat_handler(threat: ThreatDetection):
        print(f"[{threat.severity.name}] {threat.description}")
    
    monitor.register_threat_handler(threat_handler)
    
    # Запуск мониторинга
    monitor.start()
    
    try:
        # Мониторинг в течение 60 секунд
        for i in range(60):
            time.sleep(1)
            
            # Вывод статистики каждые 10 секунд
            if i % 10 == 0:
                stats = monitor.get_statistics()
                print(f"Уровень угрозы: {stats['threat_level']}")
                print(f"Пакетов проанализировано: {stats['statistics']['packets_analyzed']}")
                print(f"Угроз обнаружено: {stats['statistics']['threats_detected']}")
    
    except KeyboardInterrupt:
        print("\nОстановка мониторинга...")
    
    finally:
        # Остановка и получение отчета
        monitor.stop()
        
        report = monitor.get_threat_report()
        print("\n=== ОТЧЕТ ОБ УГРОЗАХ ===")
        print(f"Всего угроз: {report['summary']['total_threats']}")
        print(f"Критических: {report['summary']['critical_threats']}")
        print(f"Рекомендации:")
        for rec in report['recommendations']:
            print(f"  - {rec}")


if __name__ == "__main__":
    main()