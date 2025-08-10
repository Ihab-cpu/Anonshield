#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Детальный сетевой анализатор для AnonShield
Глубокий анализ трафика, протоколов и соединений
"""

import os
import sys
import time
import json
import socket
import struct
import threading
import logging
import hashlib
import binascii
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from collections import defaultdict, deque
from enum import Enum, auto
import ipaddress
import subprocess

# Импорт библиотек анализа
try:
    import psutil
    import netifaces
    from scapy.all import *
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.tls import TLS
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logging.warning("Scapy не установлен. Функции анализа будут ограничены")

try:
    import dpkt
    DPKT_AVAILABLE = True
except ImportError:
    DPKT_AVAILABLE = False

logger = logging.getLogger(__name__)


class ProtocolType(Enum):
    """Типы протоколов"""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"
    SMTP = "SMTP"
    TLS = "TLS"
    TOR = "TOR"
    VPN = "VPN"
    UNKNOWN = "UNKNOWN"


class ConnectionState(Enum):
    """Состояния соединения"""
    NEW = auto()
    ESTABLISHED = auto()
    RELATED = auto()
    INVALID = auto()
    CLOSED = auto()


@dataclass
class NetworkPacket:
    """Сетевой пакет"""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: ProtocolType
    size: int
    payload: bytes
    flags: List[str] = field(default_factory=list)
    ttl: int = 0
    checksum: int = 0
    
    def to_dict(self) -> Dict:
        return {
            'timestamp': self.timestamp.isoformat(),
            'src': f"{self.src_ip}:{self.src_port}",
            'dst': f"{self.dst_ip}:{self.dst_port}",
            'protocol': self.protocol.value,
            'size': self.size,
            'flags': self.flags,
            'ttl': self.ttl
        }


@dataclass
class NetworkConnection:
    """Сетевое соединение"""
    conn_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: ProtocolType
    state: ConnectionState
    start_time: datetime
    last_seen: datetime
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    application: Optional[str] = None
    pid: Optional[int] = None
    
    def duration(self) -> float:
        """Длительность соединения в секундах"""
        return (self.last_seen - self.start_time).total_seconds()
    
    def throughput(self) -> float:
        """Пропускная способность KB/s"""
        duration = self.duration()
        if duration > 0:
            return (self.bytes_sent + self.bytes_received) / duration / 1024
        return 0


@dataclass
class DNSQuery:
    """DNS запрос"""
    timestamp: datetime
    query: str
    query_type: str
    response: Optional[str] = None
    response_time: Optional[float] = None
    server: Optional[str] = None
    
    
@dataclass
class TLSConnection:
    """TLS/SSL соединение"""
    timestamp: datetime
    server_name: str
    cipher_suite: str
    version: str
    certificate: Optional[Dict] = None
    

class ProtocolAnalyzer:
    """Анализатор протоколов"""
    
    def __init__(self):
        self.protocol_patterns = {
            'HTTP': [b'GET ', b'POST ', b'HTTP/', b'HEAD ', b'PUT '],
            'HTTPS': [443],
            'SSH': [22, b'SSH-'],
            'FTP': [21, b'220 ', b'USER ', b'PASS '],
            'SMTP': [25, 587, b'EHLO ', b'MAIL FROM'],
            'DNS': [53],
            'TOR': [9050, 9051, 9150],
            'OpenVPN': [1194],
            'WireGuard': [51820]
        }
    
    def identify_protocol(self, packet: Any) -> ProtocolType:
        """Идентификация протокола пакета"""
        if not packet:
            return ProtocolType.UNKNOWN
        
        # Проверка по слоям Scapy
        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            src_port = packet[TCP].sport
            
            # Проверка известных портов
            if dst_port == 443 or src_port == 443:
                return ProtocolType.HTTPS
            elif dst_port == 80 or src_port == 80:
                return ProtocolType.HTTP
            elif dst_port == 22 or src_port == 22:
                return ProtocolType.SSH
            elif dst_port in [9050, 9051, 9150]:
                return ProtocolType.TOR
            
            # Проверка по payload
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                if self._is_http(payload):
                    return ProtocolType.HTTP
                elif self._is_tls(payload):
                    return ProtocolType.TLS
            
            return ProtocolType.TCP
            
        elif packet.haslayer(UDP):
            dst_port = packet[UDP].dport
            
            if dst_port == 53:
                return ProtocolType.DNS
            elif dst_port == 1194:
                return ProtocolType.VPN
            elif dst_port == 51820:
                return ProtocolType.VPN
            
            return ProtocolType.UDP
            
        elif packet.haslayer(ICMP):
            return ProtocolType.ICMP
        
        return ProtocolType.UNKNOWN
    
    def _is_http(self, payload: bytes) -> bool:
        """Проверка HTTP трафика"""
        http_methods = [b'GET ', b'POST ', b'HEAD ', b'PUT ', b'DELETE ', b'OPTIONS ']
        http_versions = [b'HTTP/1.0', b'HTTP/1.1', b'HTTP/2']
        
        for method in http_methods:
            if payload.startswith(method):
                return True
        
        for version in http_versions:
            if version in payload[:50]:
                return True
        
        return False
    
    def _is_tls(self, payload: bytes) -> bool:
        """Проверка TLS/SSL трафика"""
        if len(payload) < 3:
            return False
        
        # TLS record header
        content_type = payload[0]
        version = struct.unpack('!H', payload[1:3])[0] if len(payload) >= 3 else 0
        
        # Content types: 20=ChangeCipherSpec, 21=Alert, 22=Handshake, 23=Application
        valid_content_types = [20, 21, 22, 23]
        # TLS versions: 0x0301=TLS1.0, 0x0302=TLS1.1, 0x0303=TLS1.2, 0x0304=TLS1.3
        valid_versions = [0x0301, 0x0302, 0x0303, 0x0304]
        
        return content_type in valid_content_types and version in valid_versions
    
    def extract_http_info(self, packet: Any) -> Optional[Dict]:
        """Извлечение HTTP информации"""
        if not packet.haslayer(HTTPRequest):
            return None
        
        http_layer = packet[HTTPRequest]
        
        return {
            'method': http_layer.Method.decode() if http_layer.Method else None,
            'host': http_layer.Host.decode() if http_layer.Host else None,
            'path': http_layer.Path.decode() if http_layer.Path else None,
            'user_agent': http_layer.User_Agent.decode() if hasattr(http_layer, 'User_Agent') else None,
            'referer': http_layer.Referer.decode() if hasattr(http_layer, 'Referer') else None
        }
    
    def extract_dns_info(self, packet: Any) -> Optional[Dict]:
        """Извлечение DNS информации"""
        if not packet.haslayer(DNS):
            return None
        
        dns_layer = packet[DNS]
        
        queries = []
        answers = []
        
        # Запросы
        if dns_layer.qd:
            for i in range(dns_layer.qdcount):
                qname = dns_layer.qd[i].qname.decode() if dns_layer.qd[i].qname else ""
                qtype = dns_layer.qd[i].qtype
                queries.append({'name': qname, 'type': qtype})
        
        # Ответы
        if dns_layer.an:
            for i in range(dns_layer.ancount):
                rdata = dns_layer.an[i].rdata
                answers.append(str(rdata))
        
        return {
            'queries': queries,
            'answers': answers,
            'id': dns_layer.id
        }
    
    def extract_tls_info(self, packet: Any) -> Optional[Dict]:
        """Извлечение TLS информации"""
        if not packet.haslayer(TLS):
            return None
        
        tls_layer = packet[TLS]
        
        return {
            'version': tls_layer.version if hasattr(tls_layer, 'version') else None,
            'cipher': tls_layer.cipher if hasattr(tls_layer, 'cipher') else None,
            'length': tls_layer.len if hasattr(tls_layer, 'len') else None
        }


class FlowAnalyzer:
    """Анализатор сетевых потоков"""
    
    def __init__(self):
        self.flows = {}
        self.flow_timeout = 300  # 5 минут
        
    def process_packet(self, packet: NetworkPacket) -> str:
        """Обработка пакета и определение потока"""
        # Генерация ID потока
        flow_id = self._generate_flow_id(
            packet.src_ip, packet.dst_ip,
            packet.src_port, packet.dst_port,
            packet.protocol
        )
        
        # Обновление или создание потока
        if flow_id not in self.flows:
            self.flows[flow_id] = {
                'start_time': packet.timestamp,
                'last_seen': packet.timestamp,
                'packets': 0,
                'bytes': 0,
                'src_ip': packet.src_ip,
                'dst_ip': packet.dst_ip,
                'src_port': packet.src_port,
                'dst_port': packet.dst_port,
                'protocol': packet.protocol
            }
        
        flow = self.flows[flow_id]
        flow['last_seen'] = packet.timestamp
        flow['packets'] += 1
        flow['bytes'] += packet.size
        
        return flow_id
    
    def _generate_flow_id(self, src_ip: str, dst_ip: str, 
                         src_port: int, dst_port: int,
                         protocol: ProtocolType) -> str:
        """Генерация уникального ID потока"""
        # Сортировка для двунаправленного потока
        if src_ip < dst_ip:
            flow_str = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol.value}"
        else:
            flow_str = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol.value}"
        
        return hashlib.md5(flow_str.encode()).hexdigest()[:16]
    
    def get_flow_statistics(self) -> Dict:
        """Получение статистики потоков"""
        current_time = datetime.now()
        active_flows = 0
        total_bytes = 0
        total_packets = 0
        
        for flow_id, flow in self.flows.items():
            if (current_time - flow['last_seen']).seconds < self.flow_timeout:
                active_flows += 1
            total_bytes += flow['bytes']
            total_packets += flow['packets']
        
        return {
            'total_flows': len(self.flows),
            'active_flows': active_flows,
            'total_bytes': total_bytes,
            'total_packets': total_packets,
            'avg_flow_size': total_bytes / len(self.flows) if self.flows else 0
        }
    
    def cleanup_old_flows(self):
        """Очистка старых потоков"""
        current_time = datetime.now()
        flows_to_remove = []
        
        for flow_id, flow in self.flows.items():
            if (current_time - flow['last_seen']).seconds > self.flow_timeout:
                flows_to_remove.append(flow_id)
        
        for flow_id in flows_to_remove:
            del self.flows[flow_id]
        
        return len(flows_to_remove)


class ConnectionTracker:
    """Трекер соединений"""
    
    def __init__(self):
        self.connections = {}
        self.connection_history = deque(maxlen=10000)
        
    def track_connection(self, src_ip: str, dst_ip: str,
                        src_port: int, dst_port: int,
                        protocol: ProtocolType) -> NetworkConnection:
        """Отслеживание соединения"""
        conn_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol.value}"
        
        if conn_id not in self.connections:
            # Новое соединение
            conn = NetworkConnection(
                conn_id=conn_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                state=ConnectionState.NEW,
                start_time=datetime.now(),
                last_seen=datetime.now()
            )
            
            # Попытка определить приложение
            conn.application, conn.pid = self._identify_application(src_port, dst_port)
            
            self.connections[conn_id] = conn
        else:
            # Обновление существующего
            conn = self.connections[conn_id]
            conn.last_seen = datetime.now()
            conn.state = ConnectionState.ESTABLISHED
        
        return conn
    
    def _identify_application(self, src_port: int, dst_port: int) -> Tuple[Optional[str], Optional[int]]:
        """Идентификация приложения по портам"""
        if not psutil:
            return None, None
        
        try:
            for conn in psutil.net_connections():
                if conn.laddr and conn.raddr:
                    if (conn.laddr.port == src_port or 
                        conn.raddr.port == dst_port):
                        if conn.pid:
                            try:
                                proc = psutil.Process(conn.pid)
                                return proc.name(), conn.pid
                            except:
                                pass
        except:
            pass
        
        return None, None
    
    def update_connection_stats(self, conn_id: str, sent: bool, size: int):
        """Обновление статистики соединения"""
        if conn_id in self.connections:
            conn = self.connections[conn_id]
            if sent:
                conn.packets_sent += 1
                conn.bytes_sent += size
            else:
                conn.packets_received += 1
                conn.bytes_received += size
    
    def get_active_connections(self) -> List[NetworkConnection]:
        """Получение активных соединений"""
        current_time = datetime.now()
        active = []
        
        for conn in self.connections.values():
            if (current_time - conn.last_seen).seconds < 60:  # Активные последнюю минуту
                active.append(conn)
        
        return active
    
    def close_connection(self, conn_id: str):
        """Закрытие соединения"""
        if conn_id in self.connections:
            conn = self.connections[conn_id]
            conn.state = ConnectionState.CLOSED
            
            # Сохранение в историю
            self.connection_history.append(conn)
            
            # Удаление из активных
            del self.connections[conn_id]


class BandwidthMonitor:
    """Мониторинг пропускной способности"""
    
    def __init__(self, interface: str = None):
        self.interface = interface or self._get_default_interface()
        self.samples = deque(maxlen=60)  # Последние 60 секунд
        self.last_stats = None
        self.last_time = None
        
    def _get_default_interface(self) -> str:
        """Получение интерфейса по умолчанию"""
        try:
            gateways = netifaces.gateways()
            default = gateways.get('default', {})
            if netifaces.AF_INET in default:
                return default[netifaces.AF_INET][1]
        except:
            pass
        return 'eth0'
    
    def measure(self) -> Dict[str, float]:
        """Измерение пропускной способности"""
        if not psutil:
            return {'download': 0, 'upload': 0}
        
        current_time = time.time()
        current_stats = psutil.net_io_counters(pernic=True).get(self.interface)
        
        if not current_stats:
            return {'download': 0, 'upload': 0}
        
        if self.last_stats and self.last_time:
            time_delta = current_time - self.last_time
            
            if time_delta > 0:
                # Расчет скорости в KB/s
                download_speed = (current_stats.bytes_recv - self.last_stats.bytes_recv) / time_delta / 1024
                upload_speed = (current_stats.bytes_sent - self.last_stats.bytes_sent) / time_delta / 1024
                
                sample = {
                    'timestamp': current_time,
                    'download': download_speed,
                    'upload': upload_speed
                }
                
                self.samples.append(sample)
                
                self.last_stats = current_stats
                self.last_time = current_time
                
                return {'download': download_speed, 'upload': upload_speed}
        
        self.last_stats = current_stats
        self.last_time = current_time
        
        return {'download': 0, 'upload': 0}
    
    def get_average_speed(self, seconds: int = 60) -> Dict[str, float]:
        """Получение средней скорости за период"""
        if not self.samples:
            return {'download': 0, 'upload': 0}
        
        current_time = time.time()
        recent_samples = [s for s in self.samples 
                         if current_time - s['timestamp'] <= seconds]
        
        if not recent_samples:
            return {'download': 0, 'upload': 0}
        
        avg_download = sum(s['download'] for s in recent_samples) / len(recent_samples)
        avg_upload = sum(s['upload'] for s in recent_samples) / len(recent_samples)
        
        return {'download': avg_download, 'upload': avg_upload}


class PortScanner:
    """Сканер портов"""
    
    def __init__(self):
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt'
        }
    
    def scan_port(self, host: str, port: int, timeout: float = 1.0) -> bool:
        """Сканирование одного порта"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def scan_common_ports(self, host: str) -> List[Tuple[int, str]]:
        """Сканирование распространенных портов"""
        open_ports = []
        
        for port, service in self.common_ports.items():
            if self.scan_port(host, port, timeout=0.5):
                open_ports.append((port, service))
        
        return open_ports
    
    def detect_service(self, host: str, port: int) -> Optional[str]:
        """Определение сервиса на порту"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((host, port))
            
            # Попытка получить баннер
            sock.send(b'\r\n')
            banner = sock.recv(1024)
            sock.close()
            
            # Анализ баннера
            if b'SSH' in banner:
                return 'SSH'
            elif b'HTTP' in banner:
                return 'HTTP'
            elif b'FTP' in banner or b'220' in banner:
                return 'FTP'
            elif b'SMTP' in banner:
                return 'SMTP'
            
            return 'Unknown'
            
        except:
            return None


class NetworkAnalyzer:
    """Главный класс сетевого анализатора"""
    
    def __init__(self, interface: str = None):
        self.interface = interface or self._get_default_interface()
        self.active = False
        
        # Компоненты анализа
        self.protocol_analyzer = ProtocolAnalyzer()
        self.flow_analyzer = FlowAnalyzer()
        self.connection_tracker = ConnectionTracker()
        self.bandwidth_monitor = BandwidthMonitor(self.interface)
        self.port_scanner = PortScanner()
        
        # Буферы и статистика
        self.packet_buffer = deque(maxlen=10000)
        self.dns_queries = deque(maxlen=1000)
        self.http_requests = deque(maxlen=1000)
        self.tls_connections = deque(maxlen=1000)
        
        self.statistics = {
            'packets_captured': 0,
            'packets_analyzed': 0,
            'bytes_processed': 0,
            'protocols': defaultdict(int),
            'top_talkers': defaultdict(int),
            'dns_queries': 0,
            'http_requests': 0,
            'tls_connections': 0,
            'anomalies_detected': 0
        }
        
        # Потоки анализа
        self.capture_thread = None
        self.analysis_thread = None
        self.monitor_thread = None
        
        logger.info(f"NetworkAnalyzer инициализирован на интерфейсе {self.interface}")
    
    def _get_default_interface(self) -> str:
        """Получение интерфейса по умолчанию"""
        try:
            if netifaces:
                gateways = netifaces.gateways()
                default = gateways.get('default', {})
                if netifaces.AF_INET in default:
                    return default[netifaces.AF_INET][1]
        except:
            pass
        
        # Fallback
        if sys.platform == 'linux':
            return 'eth0'
        elif sys.platform == 'darwin':
            return 'en0'
        else:
            return 'any'
    
    def start(self):
        """Запуск анализатора"""
        if self.active:
            logger.warning("Анализатор уже запущен")
            return
        
        logger.info("Запуск сетевого анализатора...")
        self.active = True
        
        # Запуск потоков
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.analysis_thread = threading.Thread(target=self._analysis_loop, daemon=True)
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        
        self.capture_thread.start()
        self.analysis_thread.start()
        self.monitor_thread.start()
        
        logger.info("Сетевой анализатор запущен")
    
    def stop(self):
        """Остановка анализатора"""
        logger.info("Остановка сетевого анализатора...")
        self.active = False
        
        # Ожидание завершения потоков
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
        if self.analysis_thread:
            self.analysis_thread.join(timeout=5)
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        
        logger.info("Сетевой анализатор остановлен")
    
    def _capture_loop(self):
        """Цикл захвата пакетов"""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy не доступен для захвата пакетов")
            return
        
        while self.active:
            try:
                # Захват пакетов
                sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    timeout=1,
                    store=False
                )
            except Exception as e:
                logger.error(f"Ошибка захвата пакетов: {e}")
                time.sleep(1)
    
    def _process_packet(self, packet):
        """Обработка захваченного пакета"""
        try:
            self.statistics['packets_captured'] += 1
            
            # Извлечение базовой информации
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                ttl = packet[IP].ttl
                
                # Определение протокола
                protocol = self.protocol_analyzer.identify_protocol(packet)
                
                # Создание объекта пакета
                src_port = 0
                dst_port = 0
                
                if TCP in packet:
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                elif UDP in packet:
                    src_port = packet[UDP].sport
                    dst_port = packet[UDP].dport
                
                network_packet = NetworkPacket(
                    timestamp=datetime.now(),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    size=len(packet),
                    payload=bytes(packet) if packet.haslayer(Raw) else b'',
                    ttl=ttl
                )
                
                # Добавление в буфер
                self.packet_buffer.append(network_packet)
                
                # Обновление статистики
                self.statistics['bytes_processed'] += len(packet)
                self.statistics['protocols'][protocol.value] += 1
                self.statistics['top_talkers'][src_ip] += 1
                
                # Специальная обработка по протоколу
                if protocol == ProtocolType.DNS:
                    self._process_dns(packet)
                elif protocol == ProtocolType.HTTP:
                    self._process_http(packet)
                elif protocol == ProtocolType.TLS or protocol == ProtocolType.HTTPS:
                    self._process_tls(packet)
                
                # Отслеживание соединения
                conn = self.connection_tracker.track_connection(
                    src_ip, dst_ip, src_port, dst_port, protocol
                )
                
                # Обновление статистики соединения
                self.connection_tracker.update_connection_stats(
                    conn.conn_id, True, len(packet)
                )
                
                # Анализ потока
                flow_id = self.flow_analyzer.process_packet(network_packet)
                
        except Exception as e:
            logger.debug(f"Ошибка обработки пакета: {e}")
    
    def _process_dns(self, packet):
        """Обработка DNS пакета"""
        dns_info = self.protocol_analyzer.extract_dns_info(packet)
        if dns_info:
            for query in dns_info.get('queries', []):
                dns_query = DNSQuery(
                    timestamp=datetime.now(),
                    query=query['name'],
                    query_type=str(query['type']),
                    response=','.join(dns_info.get('answers', []))
                )
                self.dns_queries.append(dns_query)
                self.statistics['dns_queries'] += 1
                
                # Проверка на подозрительные домены
                if self._is_suspicious_domain(query['name']):
                    self.statistics['anomalies_detected'] += 1
                    logger.warning(f"Подозрительный DNS запрос: {query['name']}")
    
    def _process_http(self, packet):
        """Обработка HTTP пакета"""
        http_info = self.protocol_analyzer.extract_http_info(packet)
        if http_info:
            self.http_requests.append({
                'timestamp': datetime.now(),
                **http_info
            })
            self.statistics['http_requests'] += 1
            
            # Проверка на подозрительные заголовки
            if http_info.get('user_agent'):
                if self._is_suspicious_user_agent(http_info['user_agent']):
                    self.statistics['anomalies_detected'] += 1
    
    def _process_tls(self, packet):
        """Обработка TLS пакета"""
        tls_info = self.protocol_analyzer.extract_tls_info(packet)
        if tls_info:
            self.tls_connections.append({
                'timestamp': datetime.now(),
                **tls_info
            })
            self.statistics['tls_connections'] += 1
    
    def _analysis_loop(self):
        """Цикл анализа данных"""
        while self.active:
            try:
                # Анализ буфера пакетов
                if len(self.packet_buffer) >= 100:
                    self._analyze_traffic_patterns()
                
                # Очистка старых потоков
                self.flow_analyzer.cleanup_old_flows()
                
                # Обнаружение аномалий
                self._detect_anomalies()
                
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Ошибка в цикле анализа: {e}")
    
    def _monitor_loop(self):
        """Цикл мониторинга"""
        while self.active:
            try:
                # Измерение пропускной способности
                bandwidth = self.bandwidth_monitor.measure()
                
                # Обновление статистики
                self.statistics['current_bandwidth'] = bandwidth
                
                # Логирование статистики каждую минуту
                if self.statistics['packets_captured'] % 1000 == 0:
                    logger.info(f"Обработано пакетов: {self.statistics['packets_captured']}")
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Ошибка мониторинга: {e}")
    
    def _analyze_traffic_patterns(self):
        """Анализ паттернов трафика"""
        recent_packets = list(self.packet_buffer)[-1000:]
        
        # Анализ распределения протоколов
        protocol_dist = defaultdict(int)
        for packet in recent_packets:
            protocol_dist[packet.protocol.value] += 1
        
        # Обнаружение аномального распределения
        total = len(recent_packets)
        for protocol, count in protocol_dist.items():
            ratio = count / total
            
            # Пример: слишком много ICMP может быть признаком ping flood
            if protocol == 'ICMP' and ratio > 0.1:
                logger.warning(f"Обнаружено много ICMP трафика: {ratio:.2%}")
                self.statistics['anomalies_detected'] += 1
    
    def _detect_anomalies(self):
        """Обнаружение аномалий"""
        # Проверка на сканирование портов
        connections = self.connection_tracker.get_active_connections()
        
        # Группировка по источнику
        src_connections = defaultdict(list)
        for conn in connections:
            src_connections[conn.src_ip].append(conn.dst_port)
        
        # Проверка на сканирование
        for src_ip, ports in src_connections.items():
            if len(set(ports)) > 20:  # Более 20 разных портов
                logger.warning(f"Возможное сканирование портов с {src_ip}")
                self.statistics['anomalies_detected'] += 1
        
        # Проверка на DDoS
        packet_rate = len(list(self.packet_buffer)[-100:])  # Последние 100 пакетов
        if packet_rate > 90:  # Более 90 пакетов в короткий период
            logger.warning("Возможная DDoS атака")
            self.statistics['anomalies_detected'] += 1
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Проверка домена на подозрительность"""
        suspicious_patterns = [
            'tracking', 'analytics', 'telemetry', 'metrics',
            'ad', 'banner', 'popup', 'malware', 'phishing'
        ]
        
        domain_lower = domain.lower()
        for pattern in suspicious_patterns:
            if pattern in domain_lower:
                return True
        
        # Проверка на DGA (Domain Generation Algorithm)
        # Простая эвристика: много согласных подряд
        consonants = 'bcdfghjklmnpqrstvwxyz'
        consonant_count = 0
        max_consonants = 0
        
        for char in domain_lower:
            if char in consonants:
                consonant_count += 1
                max_consonants = max(max_consonants, consonant_count)
            else:
                consonant_count = 0
        
        return max_consonants > 5
    
    def _is_suspicious_user_agent(self, user_agent: str) -> bool:
        """Проверка User-Agent на подозрительность"""
        suspicious_patterns = [
            'bot', 'crawler', 'spider', 'scraper',
            'python', 'curl', 'wget', 'scanner'
        ]
        
        ua_lower = user_agent.lower()
        for pattern in suspicious_patterns:
            if pattern in ua_lower:
                return True
        
        return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Получение статистики анализа"""
        # Топ протоколов
        top_protocols = sorted(
            self.statistics['protocols'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]
        
        # Топ источников
        top_sources = sorted(
            self.statistics['top_talkers'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        
        # Статистика потоков
        flow_stats = self.flow_analyzer.get_flow_statistics()
        
        # Активные соединения
        active_connections = self.connection_tracker.get_active_connections()
        
        # Пропускная способность
        bandwidth = self.bandwidth_monitor.get_average_speed()
        
        return {
            'packets_captured': self.statistics['packets_captured'],
            'bytes_processed': self.statistics['bytes_processed'],
            'top_protocols': top_protocols,
            'top_sources': top_sources,
            'dns_queries': self.statistics['dns_queries'],
            'http_requests': self.statistics['http_requests'],
            'tls_connections': self.statistics['tls_connections'],
            'anomalies_detected': self.statistics['anomalies_detected'],
            'flow_statistics': flow_stats,
            'active_connections': len(active_connections),
            'bandwidth': bandwidth,
            'recent_dns': list(self.dns_queries)[-10:],
            'recent_http': list(self.http_requests)[-10:]
        }
    
    def get_connection_details(self, conn_id: str) -> Optional[Dict]:
        """Получение деталей соединения"""
        if conn_id in self.connection_tracker.connections:
            conn = self.connection_tracker.connections[conn_id]
            return {
                'id': conn.conn_id,
                'source': f"{conn.src_ip}:{conn.src_port}",
                'destination': f"{conn.dst_ip}:{conn.dst_port}",
                'protocol': conn.protocol.value,
                'state': conn.state.name,
                'duration': conn.duration(),
                'throughput': conn.throughput(),
                'packets_sent': conn.packets_sent,
                'packets_received': conn.packets_received,
                'bytes_sent': conn.bytes_sent,
                'bytes_received': conn.bytes_received,
                'application': conn.application,
                'pid': conn.pid
            }
        return None
    
    def scan_host(self, host: str) -> Dict[str, Any]:
        """Сканирование хоста"""
        logger.info(f"Сканирование хоста {host}...")
        
        # Сканирование портов
        open_ports = self.port_scanner.scan_common_ports(host)
        
        # Определение сервисов
        services = {}
        for port, service_name in open_ports:
            detected_service = self.port_scanner.detect_service(host, port)
            services[port] = detected_service or service_name
        
        return {
            'host': host,
            'open_ports': open_ports,
            'services': services,
            'scan_time': datetime.now().isoformat()
        }
    
    def export_pcap(self, filepath: str, count: int = 1000):
        """Экспорт пакетов в PCAP файл"""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy не доступен для экспорта PCAP")
            return False
        
        try:
            packets = []
            for net_packet in list(self.packet_buffer)[-count:]:
                # Реконструкция Scapy пакета
                pkt = IP(src=net_packet.src_ip, dst=net_packet.dst_ip)
                
                if net_packet.protocol == ProtocolType.TCP:
                    pkt = pkt / TCP(sport=net_packet.src_port, dport=net_packet.dst_port)
                elif net_packet.protocol == ProtocolType.UDP:
                    pkt = pkt / UDP(sport=net_packet.src_port, dport=net_packet.dst_port)
                
                if net_packet.payload:
                    pkt = pkt / Raw(net_packet.payload)
                
                packets.append(pkt)
            
            # Сохранение в PCAP
            wrpcap(filepath, packets)
            logger.info(f"Экспортировано {len(packets)} пакетов в {filepath}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка экспорта PCAP: {e}")
            return False


# CLI интерфейс
def main():
    """Тестирование анализатора"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AnonShield Network Analyzer')
    parser.add_argument('-i', '--interface', help='Сетевой интерфейс')
    parser.add_argument('-t', '--time', type=int, default=60,
                       help='Время анализа в секундах')
    parser.add_argument('--scan', help='Сканировать хост')
    parser.add_argument('--export', help='Экспорт в PCAP')
    
    args = parser.parse_args()
    
    # Инициализация анализатора
    analyzer = NetworkAnalyzer(args.interface)
    
    if args.scan:
        # Режим сканирования
        result = analyzer.scan_host(args.scan)
        print(f"\n=== Результаты сканирования {args.scan} ===")
        print(f"Открытые порты:")
        for port, service in result['services'].items():
            print(f"  {port}: {service}")
    
    else:
        # Режим мониторинга
        print(f"Запуск анализа на {args.time} секунд...")
        analyzer.start()
        
        try:
            # Мониторинг
            start_time = time.time()
            while time.time() - start_time < args.time:
                time.sleep(5)
                
                # Вывод статистики
                stats = analyzer.get_statistics()
                print(f"\rПакетов: {stats['packets_captured']} | "
                      f"DNS: {stats['dns_queries']} | "
                      f"HTTP: {stats['http_requests']} | "
                      f"Аномалий: {stats['anomalies_detected']}", end='')
        
        except KeyboardInterrupt:
            print("\n\nОстановка...")
        
        finally:
            analyzer.stop()
            
            # Финальная статистика
            stats = analyzer.get_statistics()
            print("\n\n=== ИТОГОВАЯ СТАТИСТИКА ===")
            print(f"Захвачено пакетов: {stats['packets_captured']}")
            print(f"Обработано байт: {stats['bytes_processed'] / 1024 / 1024:.2f} MB")
            
            print("\nТоп протоколов:")
            for protocol, count in stats['top_protocols']:
                print(f"  {protocol}: {count}")
            
            print("\nТоп источников:")
            for ip, count in stats['top_sources'][:5]:
                print(f"  {ip}: {count} пакетов")
            
            print(f"\nПропускная способность:")
            print(f"  Download: {stats['bandwidth']['download']:.2f} KB/s")
            print(f"  Upload: {stats['bandwidth']['upload']:.2f} KB/s")
            
            print(f"\nАномалий обнаружено: {stats['anomalies_detected']}")
            
            # Экспорт если указан
            if args.export:
                if analyzer.export_pcap(args.export):
                    print(f"\nДанные экспортированы в {args.export}")


if __name__ == "__main__":
    main()