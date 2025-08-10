#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Модуль управления цепочкой маршрутизации AnonShield
SSL → VPN → Tor → SSH/ProxyChains
"""

import os
import sys
import time
import json
import subprocess
import threading
import logging
import socket
import random
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum, auto
from concurrent.futures import ThreadPoolExecutor, as_completed

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class RouteType(Enum):
    """Типы маршрутов в цепочке"""
    SSL = auto()
    VPN = auto()
    TOR = auto()
    SSH = auto()
    PROXYCHAINS = auto()
    SHADOWSOCKS = auto()
    WIREGUARD = auto()
    I2P = auto()


class RouteStatus(Enum):
    """Статусы маршрута"""
    INACTIVE = "inactive"
    CONNECTING = "connecting"
    ACTIVE = "active"
    ERROR = "error"
    DISCONNECTING = "disconnecting"


@dataclass
class RouteNode:
    """Узел в цепочке маршрутизации"""
    node_type: RouteType
    config: Dict[str, Any]
    process: Optional[subprocess.Popen] = None
    status: RouteStatus = RouteStatus.INACTIVE
    pid: Optional[int] = None
    port: Optional[int] = None
    interface: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Валидация конфигурации узла"""
        required_fields = self._get_required_fields()
        for field in required_fields:
            if field not in self.config:
                raise ValueError(f"Отсутствует обязательное поле '{field}' для {self.node_type.name}")
    
    def _get_required_fields(self) -> List[str]:
        """Получить обязательные поля для типа узла"""
        requirements = {
            RouteType.SSL: ['host', 'port', 'cert_path'],
            RouteType.VPN: ['server', 'protocol', 'config_path'],
            RouteType.TOR: ['socks_port', 'control_port'],
            RouteType.SSH: ['host', 'port', 'user', 'key_path'],
            RouteType.PROXYCHAINS: ['config_path', 'proxy_list'],
            RouteType.SHADOWSOCKS: ['server', 'port', 'password', 'method'],
            RouteType.WIREGUARD: ['interface', 'config_path'],
            RouteType.I2P: ['router_port', 'proxy_port']
        }
        return requirements.get(self.node_type, [])


class RouteManager:
    """Менеджер управления цепочкой маршрутизации"""
    
    def __init__(self, config_path: str = "/etc/anonshield/routes.json"):
        self.config_path = Path(config_path)
        self.routes: List[RouteNode] = []
        self.active_chain: List[RouteNode] = []
        self.lock = threading.RLock()
        self.executor = ThreadPoolExecutor(max_workers=10)
        self.monitoring_thread: Optional[threading.Thread] = None
        self.stop_monitoring = threading.Event()
        
        # Статистика соединений
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'connections_total': 0,
            'connections_failed': 0,
            'uptime': 0,
            'start_time': None
        }
        
        # Кэш DNS
        self.dns_cache = {}
        
        # Пути к конфигурационным файлам
        self.paths = {
            'stunnel_conf': '/etc/anonshield/stunnel.conf',
            'vpn_configs': '/etc/anonshield/vpn/',
            'tor_config': '/etc/tor/torrc.anonshield',
            'proxychains_conf': '/etc/proxychains4.conf',
            'ssh_configs': '/etc/anonshield/ssh/',
            'shadowsocks_conf': '/etc/anonshield/shadowsocks.json',
            'i2p_config': '/etc/anonshield/i2p/',
            'temp_dir': '/tmp/anonshield/',
            'pid_dir': '/var/run/anonshield/',
            'log_dir': '/var/log/anonshield/'
        }
        
        # Создание необходимых директорий
        self._create_directories()
        
        # Загрузка конфигурации
        self.config = self._load_config()
        
        # Инициализация мониторинга
        self._start_monitoring()
    
    def _create_directories(self):
        """Создание необходимых директорий"""
        for path in self.paths.values():
            Path(path).mkdir(parents=True, exist_ok=True)
    
    def _load_config(self) -> Dict[str, Any]:
        """Загрузка конфигурации маршрутов"""
        try:
            if self.config_path.exists():
                with open(self.config_path, 'r') as f:
                    return json.load(f)
            else:
                # Создание дефолтной конфигурации
                default_config = self._get_default_config()
                self._save_config(default_config)
                return default_config
        except Exception as e:
            logger.error(f"Ошибка загрузки конфигурации: {e}")
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Получить дефолтную конфигурацию"""
        return {
            "profiles": {
                "max_anon": {
                    "chain": ["SSL", "VPN", "TOR", "PROXYCHAINS"],
                    "dns": "dnscrypt",
                    "killswitch": True,
                    "sandbox": True
                },
                "max_speed": {
                    "chain": ["VPN", "PROXYCHAINS"],
                    "dns": "cloudflare",
                    "killswitch": True,
                    "sandbox": False
                },
                "tor_only": {
                    "chain": ["TOR"],
                    "dns": "tor",
                    "killswitch": True,
                    "sandbox": True
                }
            },
            "nodes": {
                "ssl": [],
                "vpn": [],
                "tor": {
                    "bridges": [],
                    "exit_nodes": [],
                    "entry_nodes": []
                },
                "ssh": [],
                "proxies": []
            },
            "settings": {
                "auto_reconnect": True,
                "connection_timeout": 30,
                "retry_attempts": 3,
                "log_level": "INFO"
            }
        }
    
    def _save_config(self, config: Dict[str, Any]):
        """Сохранение конфигурации"""
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_path, 'w') as f:
                json.dump(config, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"Ошибка сохранения конфигурации: {e}")
    
    def build_chain(self, profile: str = "max_anon") -> List[RouteNode]:
        """Построение цепочки маршрутов по профилю"""
        with self.lock:
            try:
                profile_config = self.config['profiles'].get(profile)
                if not profile_config:
                    raise ValueError(f"Профиль '{profile}' не найден")
                
                chain = []
                for route_type in profile_config['chain']:
                    node = self._create_node(RouteType[route_type])
                    if node:
                        chain.append(node)
                
                self.routes = chain
                logger.info(f"Построена цепочка из {len(chain)} узлов для профиля '{profile}'")
                return chain
                
            except Exception as e:
                logger.error(f"Ошибка построения цепочки: {e}")
                raise
    
    def _create_node(self, route_type: RouteType) -> Optional[RouteNode]:
        """Создание узла маршрута"""
        try:
            if route_type == RouteType.SSL:
                return self._create_ssl_node()
            elif route_type == RouteType.VPN:
                return self._create_vpn_node()
            elif route_type == RouteType.TOR:
                return self._create_tor_node()
            elif route_type == RouteType.SSH:
                return self._create_ssh_node()
            elif route_type == RouteType.PROXYCHAINS:
                return self._create_proxychains_node()
            elif route_type == RouteType.SHADOWSOCKS:
                return self._create_shadowsocks_node()
            elif route_type == RouteType.I2P:
                return self._create_i2p_node()
            else:
                logger.warning(f"Неподдерживаемый тип маршрута: {route_type}")
                return None
        except Exception as e:
            logger.error(f"Ошибка создания узла {route_type}: {e}")
            return None
    
    def _create_ssl_node(self) -> RouteNode:
        """Создание SSL туннеля (stunnel)"""
        ssl_servers = self.config['nodes'].get('ssl', [])
        if not ssl_servers:
            # Использовать дефолтную конфигурацию
            ssl_config = {
                'host': '127.0.0.1',
                'port': 8443,
                'cert_path': '/etc/anonshield/certs/stunnel.pem',
                'accept': '127.0.0.1:7777',
                'connect': '127.0.0.1:8888'
            }
        else:
            ssl_config = random.choice(ssl_servers)
        
        # Генерация конфигурации stunnel
        self._generate_stunnel_config(ssl_config)
        
        return RouteNode(
            node_type=RouteType.SSL,
            config=ssl_config,
            port=ssl_config['port']
        )
    
    def _create_vpn_node(self) -> RouteNode:
        """Создание VPN соединения"""
        vpn_servers = self.config['nodes'].get('vpn', [])
        if not vpn_servers:
            # Дефолтная конфигурация
            vpn_config = {
                'server': 'vpn.example.com',
                'protocol': 'openvpn',
                'config_path': '/etc/anonshield/vpn/default.ovpn',
                'auth_path': '/etc/anonshield/vpn/auth.txt',
                'port': 1194
            }
        else:
            vpn_config = random.choice(vpn_servers)
        
        return RouteNode(
            node_type=RouteType.VPN,
            config=vpn_config,
            interface='tun0'
        )
    
    def _create_tor_node(self) -> RouteNode:
        """Создание Tor узла"""
        tor_config = {
            'socks_port': 9050,
            'control_port': 9051,
            'data_dir': '/var/lib/tor-anonshield',
            'config_file': self.paths['tor_config'],
            'use_bridges': False,
            'exit_nodes': self.config['nodes']['tor'].get('exit_nodes', []),
            'entry_nodes': self.config['nodes']['tor'].get('entry_nodes', [])
        }
        
        # Генерация torrc
        self._generate_tor_config(tor_config)
        
        return RouteNode(
            node_type=RouteType.TOR,
            config=tor_config,
            port=tor_config['socks_port']
        )
    
    def _create_ssh_node(self) -> RouteNode:
        """Создание SSH туннеля"""
        ssh_servers = self.config['nodes'].get('ssh', [])
        if not ssh_servers:
            ssh_config = {
                'host': 'ssh.example.com',
                'port': 22,
                'user': 'tunnel',
                'key_path': '/etc/anonshield/ssh/id_rsa',
                'local_port': 8080,
                'dynamic': True
            }
        else:
            ssh_config = random.choice(ssh_servers)
        
        return RouteNode(
            node_type=RouteType.SSH,
            config=ssh_config,
            port=ssh_config.get('local_port', 8080)
        )
    
    def _create_shadowsocks_node(self) -> RouteNode:
        """Создание Shadowsocks узла"""
        ss_servers = self.config['nodes'].get('shadowsocks', [])
        if not ss_servers:
            ss_config = {
                'server': '1.2.3.4',
                'port': 8388,
                'password': 'password',
                'method': 'chacha20-ietf-poly1305',
                'local_port': 1080,
                'timeout': 300,
                'fast_open': True
            }
        else:
            ss_config = random.choice(ss_servers)
        
        # Генерация конфигурации shadowsocks
        self._generate_shadowsocks_config(ss_config)
        
        return RouteNode(
            node_type=RouteType.SHADOWSOCKS,
            config=ss_config,
            port=ss_config['local_port']
        )
    
    def _create_i2p_node(self) -> RouteNode:
        """Создание I2P узла"""
        i2p_config = {
            'router_port': 7657,
            'proxy_port': 4444,
            'socks_port': 4445,
            'sam_port': 7656,
            'config_dir': self.paths['i2p_config'],
            'bandwidth': 256,  # KB/s
            'share_percent': 80
        }
        
        return RouteNode(
            node_type=RouteType.I2P,
            config=i2p_config,
            port=i2p_config['proxy_port']
        )
    
    def _create_proxychains_node(self) -> RouteNode:
        """Создание ProxyChains конфигурации"""
        proxy_list = self.config['nodes'].get('proxies', [])
        if not proxy_list:
            proxy_list = [
                {'type': 'socks5', 'host': '127.0.0.1', 'port': 9050}
            ]
        
        proxychains_config = {
            'config_path': self.paths['proxychains_conf'],
            'proxy_list': proxy_list,
            'chain_type': 'dynamic',  # dynamic, strict, random
            'chain_len': 3,
            'quiet_mode': False
        }
        
        # Генерация конфигурации proxychains
        self._generate_proxychains_config(proxychains_config)
        
        return RouteNode(
            node_type=RouteType.PROXYCHAINS,
            config=proxychains_config
        )
    
    def start_chain(self, chain: Optional[List[RouteNode]] = None) -> bool:
        """Запуск цепочки маршрутов"""
        with self.lock:
            try:
                if chain is None:
                    chain = self.routes
                
                if not chain:
                    logger.error("Цепочка маршрутов пуста")
                    return False
                
                logger.info(f"Запуск цепочки из {len(chain)} узлов...")
                
                # Последовательный запуск узлов
                for i, node in enumerate(chain):
                    logger.info(f"Запуск узла {i+1}/{len(chain)}: {node.node_type.name}")
                    
                    if not self._start_node(node):
                        logger.error(f"Не удалось запустить узел {node.node_type.name}")
                        # Откат запущенных узлов
                        self._rollback_chain(chain[:i])
                        return False
                    
                    # Задержка между запусками
                    time.sleep(2)
                
                self.active_chain = chain
                logger.info("Цепочка успешно запущена")
                return True
                
            except Exception as e:
                logger.error(f"Ошибка запуска цепочки: {e}")
                return False
    
    def _start_node(self, node: RouteNode) -> bool:
        """Запуск отдельного узла"""
        try:
            node.status = RouteStatus.CONNECTING
            
            if node.node_type == RouteType.SSL:
                return self._start_stunnel(node)
            elif node.node_type == RouteType.VPN:
                return self._start_vpn(node)
            elif node.node_type == RouteType.TOR:
                return self._start_tor(node)
            elif node.node_type == RouteType.SSH:
                return self._start_ssh(node)
            elif node.node_type == RouteType.SHADOWSOCKS:
                return self._start_shadowsocks(node)
            elif node.node_type == RouteType.I2P:
                return self._start_i2p(node)
            elif node.node_type == RouteType.PROXYCHAINS:
                # ProxyChains не требует запуска процесса
                node.status = RouteStatus.ACTIVE
                return True
            else:
                logger.warning(f"Неизвестный тип узла: {node.node_type}")
                return False
                
        except Exception as e:
            logger.error(f"Ошибка запуска узла {node.node_type}: {e}")
            node.status = RouteStatus.ERROR
            return False
    
    def _start_stunnel(self, node: RouteNode) -> bool:
        """Запуск stunnel"""
        try:
            cmd = ['stunnel', self.paths['stunnel_conf']]
            node.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            # Проверка запуска
            time.sleep(2)
            if node.process.poll() is None:
                node.pid = node.process.pid
                node.status = RouteStatus.ACTIVE
                self._save_pid(node.node_type.name, node.pid)
                logger.info(f"Stunnel запущен (PID: {node.pid})")
                return True
            else:
                stderr = node.process.stderr.read().decode()
                logger.error(f"Stunnel не запустился: {stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Ошибка запуска stunnel: {e}")
            return False
    
    def _start_vpn(self, node: RouteNode) -> bool:
        """Запуск VPN соединения"""
        try:
            config = node.config
            
            if config['protocol'] == 'openvpn':
                cmd = [
                    'openvpn',
                    '--config', config['config_path'],
                    '--daemon',
                    '--log', '/var/log/anonshield/openvpn.log',
                    '--writepid', f"{self.paths['pid_dir']}/openvpn.pid"
                ]
                
                if 'auth_path' in config:
                    cmd.extend(['--auth-user-pass', config['auth_path']])
                
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    # Ожидание подключения
                    for _ in range(15):
                        if self._check_vpn_connection():
                            node.status = RouteStatus.ACTIVE
                            # Получение PID
                            pid_file = Path(f"{self.paths['pid_dir']}/openvpn.pid")
                            if pid_file.exists():
                                node.pid = int(pid_file.read_text().strip())
                            logger.info(f"VPN подключен (PID: {node.pid})")
                            return True
                        time.sleep(2)
                    
                    logger.error("Таймаут подключения VPN")
                    return False
                else:
                    logger.error(f"Ошибка запуска OpenVPN: {result.stderr}")
                    return False
                    
            elif config['protocol'] == 'wireguard':
                # Реализация WireGuard
                cmd = ['wg-quick', 'up', config['interface']]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    node.status = RouteStatus.ACTIVE
                    node.interface = config['interface']
                    logger.info(f"WireGuard интерфейс {config['interface']} поднят")
                    return True
                else:
                    logger.error(f"Ошибка запуска WireGuard: {result.stderr}")
                    return False
            
            else:
                logger.error(f"Неподдерживаемый протокол VPN: {config['protocol']}")
                return False
                
        except Exception as e:
            logger.error(f"Ошибка запуска VPN: {e}")
            return False
    
    def _start_tor(self, node: RouteNode) -> bool:
        """Запуск Tor"""
        try:
            cmd = [
                'tor',
                '-f', node.config['config_file'],
                '--DataDirectory', node.config['data_dir'],
                '--PidFile', f"{self.paths['pid_dir']}/tor.pid",
                '--Log', 'notice file /var/log/anonshield/tor.log'
            ]
            
            node.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            # Ожидание запуска Tor
            for _ in range(30):
                if self._check_tor_connection(node.config['socks_port']):
                    node.pid = node.process.pid
                    node.status = RouteStatus.ACTIVE
                    self._save_pid('tor', node.pid)
                    logger.info(f"Tor запущен (PID: {node.pid}, SOCKS: {node.config['socks_port']})")
                    return True
                time.sleep(1)
            
            logger.error("Таймаут запуска Tor")
            return False
            
        except Exception as e:
            logger.error(f"Ошибка запуска Tor: {e}")
            return False
    
    def _start_ssh(self, node: RouteNode) -> bool:
        """Запуск SSH туннеля"""
        try:
            config = node.config
            
            if config.get('dynamic', False):
                # Динамический SOCKS прокси
                cmd = [
                    'ssh',
                    '-D', str(config['local_port']),
                    '-N',  # Не выполнять команды
                    '-f',  # В фоне
                    '-o', 'StrictHostKeyChecking=no',
                    '-o', 'UserKnownHostsFile=/dev/null',
                    '-o', 'ServerAliveInterval=60',
                    '-o', 'ServerAliveCountMax=3',
                    '-i', config['key_path'],
                    f"{config['user']}@{config['host']}",
                    '-p', str(config['port'])
                ]
            else:
                # Обычный туннель
                cmd = [
                    'ssh',
                    '-L', f"{config['local_port']}:{config.get('remote_host', 'localhost')}:{config.get('remote_port', 80)}",
                    '-N', '-f',
                    '-o', 'StrictHostKeyChecking=no',
                    '-o', 'UserKnownHostsFile=/dev/null',
                    '-i', config['key_path'],
                    f"{config['user']}@{config['host']}",
                    '-p', str(config['port'])
                ]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Получение PID SSH процесса
                pid_cmd = ['pgrep', '-f', f"ssh.*{config['host']}.*{config['local_port']}"]
                pid_result = subprocess.run(pid_cmd, capture_output=True, text=True)
                
                if pid_result.stdout:
                    node.pid = int(pid_result.stdout.strip().split('\n')[0])
                    node.status = RouteStatus.ACTIVE
                    self._save_pid('ssh', node.pid)
                    logger.info(f"SSH туннель запущен (PID: {node.pid}, порт: {config['local_port']})")
                    return True
                    
            logger.error(f"Ошибка запуска SSH туннеля: {result.stderr}")
            return False
            
        except Exception as e:
            logger.error(f"Ошибка запуска SSH: {e}")
            return False
    
    def _start_shadowsocks(self, node: RouteNode) -> bool:
        """Запуск Shadowsocks"""
        try:
            config = node.config
            
            # Запуск ss-local для клиента
            cmd = [
                'ss-local',
                '-c', self.paths['shadowsocks_conf'],
                '-f', f"{self.paths['pid_dir']}/shadowsocks.pid",
                '-v'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Проверка запуска
                time.sleep(2)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                if sock.connect_ex(('127.0.0.1', config['local_port'])) == 0:
                    sock.close()
                    
                    # Получение PID
                    pid_file = Path(f"{self.paths['pid_dir']}/shadowsocks.pid")
                    if pid_file.exists():
                        node.pid = int(pid_file.read_text().strip())
                    
                    node.status = RouteStatus.ACTIVE
                    logger.info(f"Shadowsocks запущен (PID: {node.pid}, порт: {config['local_port']})")
                    return True
                sock.close()
                
            logger.error(f"Ошибка запуска Shadowsocks: {result.stderr}")
            return False
            
        except Exception as e:
            logger.error(f"Ошибка запуска Shadowsocks: {e}")
            return False
    
    def _start_i2p(self, node: RouteNode) -> bool:
        """Запуск I2P роутера"""
        try:
            config = node.config
            
            # Запуск I2P роутера
            cmd = [
                'i2prouter', 'start'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, cwd='/usr/share/i2p')
            
            if result.returncode == 0:
                # Ожидание запуска I2P (может занять время)
                logger.info("Ожидание запуска I2P роутера...")
                for _ in range(60):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    if sock.connect_ex(('127.0.0.1', config['proxy_port'])) == 0:
                        sock.close()
                        node.status = RouteStatus.ACTIVE
                        logger.info(f"I2P роутер запущен (HTTP прокси: {config['proxy_port']}, SOCKS: {config['socks_port']})")
                        return True
                    sock.close()
                    time.sleep(2)
                
                logger.error("Таймаут запуска I2P")
                return False
            else:
                logger.error(f"Ошибка запуска I2P: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Ошибка запуска I2P: {e}")
            return False
    
    def stop_chain(self) -> bool:
        """Остановка всей цепочки"""
        with self.lock:
            try:
                logger.info("Остановка цепочки маршрутов...")
                
                # Остановка в обратном порядке
                for node in reversed(self.active_chain):
                    self._stop_node(node)
                
                self.active_chain = []
                logger.info("Цепочка остановлена")
                return True
                
            except Exception as e:
                logger.error(f"Ошибка остановки цепочки: {e}")
                return False
    
    def _stop_node(self, node: RouteNode) -> bool:
        """Остановка отдельного узла"""
        try:
            node.status = RouteStatus.DISCONNECTING
            
            if node.node_type == RouteType.VPN:
                if node.config['protocol'] == 'openvpn':
                    if node.pid:
                        os.kill(node.pid, 15)  # SIGTERM
                elif node.config['protocol'] == 'wireguard':
                    subprocess.run(['wg-quick', 'down', node.interface])
                    
            elif node.process:
                node.process.terminate()
                node.process.wait(timeout=5)
                
            elif node.pid:
                os.kill(node.pid, 15)
                
            node.status = RouteStatus.INACTIVE
            logger.info(f"Узел {node.node_type.name} остановлен")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка остановки узла {node.node_type}: {e}")
            return False
    
    def _rollback_chain(self, nodes: List[RouteNode]):
        """Откат запущенных узлов при ошибке"""
        logger.info("Откат запущенных узлов...")
        for node in reversed(nodes):
            self._stop_node(node)
    
    def get_chain_status(self) -> Dict[str, Any]:
        """Получение статуса цепочки"""
        with self.lock:
            return {
                'active': len(self.active_chain) > 0,
                'nodes': [
                    {
                        'type': node.node_type.name,
                        'status': node.status.value,
                        'pid': node.pid,
                        'port': node.port,
                        'interface': node.interface
                    }
                    for node in self.active_chain
                ],
                'current_ip': self._get_current_ip(),
                'tor_circuit': self._get_tor_circuit() if any(n.node_type == RouteType.TOR for n in self.active_chain) else None
            }
    
    def _get_current_ip(self) -> str:
        """Получение текущего внешнего IP"""
        try:
            # Используем Tor check если Tor активен
            if any(n.node_type == RouteType.TOR and n.status == RouteStatus.ACTIVE for n in self.active_chain):
                import requests
                proxies = {'http': 'socks5://127.0.0.1:9050', 'https': 'socks5://127.0.0.1:9050'}
                response = requests.get('https://check.torproject.org/api/ip', proxies=proxies, timeout=10)
                return response.json().get('IP', 'Unknown')
            else:
                import requests
                response = requests.get('https://api.ipify.org?format=json', timeout=10)
                return response.json().get('ip', 'Unknown')
        except:
            return 'Unknown'
    
    def _get_tor_circuit(self) -> List[str]:
        """Получение информации о текущем Tor circuit"""
        try:
            from stem import Signal
            from stem.control import Controller
            
            with Controller.from_port(port=9051) as controller:
                controller.authenticate()
                circuit_info = []
                for circuit in controller.get_circuits():
                    if circuit.status == 'BUILT':
                        path = [f"{hop.fingerprint[:8]} ({hop.nickname})" for hop in circuit.path]
                        circuit_info.append(path)
                return circuit_info
        except:
            return []
    
    def rotate_chain(self) -> bool:
        """Ротация узлов в цепочке"""
        with self.lock:
            try:
                logger.info("Ротация цепочки...")
                
                # Для Tor - новая цепь
                for node in self.active_chain:
                    if node.node_type == RouteType.TOR:
                        self._new_tor_circuit()
                
                # Для VPN/SSH - переподключение к другому серверу
                # TODO: реализовать ротацию серверов
                
                return True
                
            except Exception as e:
                logger.error(f"Ошибка ротации: {e}")
                return False
    
    def _new_tor_circuit(self):
        """Запрос новой цепи Tor"""
        try:
            from stem import Signal
            from stem.control import Controller
            
            with Controller.from_port(port=9051) as controller:
                controller.authenticate()
                controller.signal(Signal.NEWNYM)
                logger.info("Запрошена новая Tor цепь")
        except Exception as e:
            logger.error(f"Ошибка смены Tor цепи: {e}")
    
    def _check_vpn_connection(self) -> bool:
        """Проверка VPN соединения"""
        try:
            result = subprocess.run(['ip', 'link', 'show', 'tun0'], capture_output=True)
            return result.returncode == 0
        except:
            return False
    
    def _check_tor_connection(self, port: int) -> bool:
        """Проверка Tor соединения"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            return result == 0
        except:
            return False
    
    def _generate_stunnel_config(self, config: Dict[str, Any]):
        """Генерация конфигурации stunnel"""
        stunnel_conf = f"""
; Stunnel configuration for AnonShield
foreground = no
pid = {self.paths['pid_dir']}/stunnel.pid
debug = 5
output = /var/log/anonshield/stunnel.log

[anonshield]
client = yes
accept = {config['accept']}
connect = {config['connect']}
cert = {config['cert_path']}
verify = 0
"""
        Path(self.paths['stunnel_conf']).write_text(stunnel_conf)
    
    def _generate_tor_config(self, config: Dict[str, Any]):
        """Генерация конфигурации Tor"""
        tor_conf = f"""
# Tor configuration for AnonShield
SocksPort {config['socks_port']}
ControlPort {config['control_port']}
DataDirectory {config['data_dir']}

# Безопасность
SafeLogging 1
AvoidDiskWrites 1
DisableDebuggerAttachment 1

# Производительность
NumEntryGuards 3
CircuitBuildTimeout 10
LearnCircuitBuildTimeout 0
"""
        
        # Добавление мостов если нужно
        if config.get('use_bridges'):
            tor_conf += "\nUseBridges 1\n"
            for bridge in config.get('bridges', []):
                tor_conf += f"Bridge {bridge}\n"
        
        # Выбор exit/entry узлов
        if config.get('exit_nodes'):
            tor_conf += f"ExitNodes {','.join(config['exit_nodes'])}\n"
        if config.get('entry_nodes'):
            tor_conf += f"EntryNodes {','.join(config['entry_nodes'])}\n"
        
        Path(config['config_file']).write_text(tor_conf)
    
    def _generate_proxychains_config(self, config: Dict[str, Any]):
        """Генерация конфигурации ProxyChains"""
        proxychains_conf = f"""
# ProxyChains configuration for AnonShield
{config['chain_type']}_chain
{'quiet_mode' if config.get('quiet_mode') else ''}
chain_len = {config.get('chain_len', 2)}
proxy_dns
remote_dns_subnet 224
tcp_read_time_out 15000
tcp_connect_time_out 8000

[ProxyList]
"""
        # Добавление прокси
        for proxy in config['proxy_list']:
            proxy_line = f"{proxy['type']} {proxy['host']} {proxy['port']}"
            if 'user' in proxy:
                proxy_line += f" {proxy['user']} {proxy['password']}"
            proxychains_conf += proxy_line + "\n"
        
        Path(config['config_path']).write_text(proxychains_conf)
    
    def _generate_shadowsocks_config(self, config: Dict[str, Any]):
        """Генерация конфигурации Shadowsocks"""
        ss_config = {
            "server": config['server'],
            "server_port": config['port'],
            "local_address": "127.0.0.1",
            "local_port": config['local_port'],
            "password": config['password'],
            "timeout": config.get('timeout', 300),
            "method": config['method'],
            "fast_open": config.get('fast_open', True),
            "workers": 1,
            "prefer_ipv6": False
        }
        
        config_path = Path(self.paths['shadowsocks_conf'])
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(config_path, 'w') as f:
            json.dump(ss_config, f, indent=2)
    
    def export_chain_config(self, filename: str) -> bool:
        """Экспорт конфигурации цепочки"""
        try:
            export_data = {
                'chain': [
                    {
                        'type': node.node_type.name,
                        'config': node.config,
                        'metadata': node.metadata
                    }
                    for node in self.active_chain
                ],
                'timestamp': time.time(),
                'stats': self.stats
            }
            
            with open(filename, 'w') as f:
                json.dump(export_data, f, indent=2)
            
            logger.info(f"Конфигурация экспортирована в {filename}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка экспорта конфигурации: {e}")
            return False
    
    def import_chain_config(self, filename: str) -> bool:
        """Импорт конфигурации цепочки"""
        try:
            with open(filename, 'r') as f:
                import_data = json.load(f)
            
            # Построение цепочки из импортированных данных
            chain = []
            for node_data in import_data['chain']:
                node = RouteNode(
                    node_type=RouteType[node_data['type']],
                    config=node_data['config'],
                    metadata=node_data.get('metadata', {})
                )
                chain.append(node)
            
            self.routes = chain
            logger.info(f"Конфигурация импортирована из {filename}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка импорта конфигурации: {e}")
            return False
    
    def add_custom_proxy(self, proxy_type: str, host: str, port: int, 
                        user: str = None, password: str = None) -> bool:
        """Добавление кастомного прокси в цепочку"""
        try:
            proxy = {
                'type': proxy_type,
                'host': host,
                'port': port
            }
            
            if user and password:
                proxy['user'] = user
                proxy['password'] = password
            
            # Добавление в конфигурацию
            if 'proxies' not in self.config['nodes']:
                self.config['nodes']['proxies'] = []
            
            self.config['nodes']['proxies'].append(proxy)
            self._save_config(self.config)
            
            logger.info(f"Добавлен прокси {proxy_type}://{host}:{port}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка добавления прокси: {e}")
            return False
    
    def validate_chain(self) -> Dict[str, Any]:
        """Валидация текущей цепочки"""
        results = {
            'valid': True,
            'nodes': [],
            'warnings': [],
            'errors': []
        }
        
        for node in self.active_chain:
            node_result = {
                'type': node.node_type.name,
                'status': node.status.value,
                'checks': {}
            }
            
            # Проверка доступности портов
            if node.port:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                port_check = sock.connect_ex(('127.0.0.1', node.port)) == 0
                sock.close()
                node_result['checks']['port'] = port_check
                
                if not port_check:
                    results['errors'].append(f"{node.node_type.name}: порт {node.port} недоступен")
                    results['valid'] = False
            
            # Проверка процессов
            if node.pid:
                try:
                    os.kill(node.pid, 0)
                    node_result['checks']['process'] = True
                except OSError:
                    node_result['checks']['process'] = False
                    results['errors'].append(f"{node.node_type.name}: процесс {node.pid} не найден")
                    results['valid'] = False
            
            results['nodes'].append(node_result)
        
        return results
    
    def get_bandwidth_stats(self) -> Dict[str, int]:
        """Получение статистики пропускной способности"""
        try:
            import psutil
            
            stats = {}
            for node in self.active_chain:
                if node.interface:
                    # Статистика по сетевому интерфейсу
                    net_io = psutil.net_io_counters(pernic=True).get(node.interface)
                    if net_io:
                        stats[node.node_type.name] = {
                            'bytes_sent': net_io.bytes_sent,
                            'bytes_recv': net_io.bytes_recv,
                            'packets_sent': net_io.packets_sent,
                            'packets_recv': net_io.packets_recv
                        }
                elif node.pid:
                    # Статистика по процессу
                    try:
                        process = psutil.Process(node.pid)
                        connections = process.connections()
                        stats[node.node_type.name] = {
                            'connections': len(connections),
                            'memory': process.memory_info().rss
                        }
                    except:
                        pass
            
            return stats
            
        except Exception as e:
            logger.error(f"Ошибка получения статистики: {e}")
            return {}
    
    def test_anonymity(self) -> Dict[str, Any]:
        """Тестирование уровня анонимности"""
        tests = {
            'ip_leak': False,
            'dns_leak': False,
            'webrtc_leak': False,
            'tor_check': False,
            'fingerprint': {},
            'headers': {}
        }
        
        try:
            import requests
            
            # Настройка прокси для запросов
            proxies = self._get_request_proxies()
            
            # Тест IP утечек
            try:
                # Проверка через Tor
                if any(n.node_type == RouteType.TOR for n in self.active_chain):
                    response = requests.get(
                        'https://check.torproject.org/api/ip',
                        proxies=proxies,
                        timeout=10
                    )
                    data = response.json()
                    tests['tor_check'] = data.get('IsTor', False)
                    tests['external_ip'] = data.get('IP')
                
                # Общая проверка IP
                response = requests.get(
                    'https://api.ipify.org?format=json',
                    proxies=proxies,
                    timeout=10
                )
                tests['current_ip'] = response.json().get('ip')
                
                # Проверка утечки реального IP
                real_ip_response = requests.get(
                    'https://api.ipify.org?format=json',
                    timeout=10
                )
                real_ip = real_ip_response.json().get('ip')
                
                tests['ip_leak'] = (real_ip == tests.get('current_ip'))
                
            except Exception as e:
                logger.error(f"Ошибка теста IP: {e}")
            
            # Тест DNS утечек
            try:
                response = requests.get(
                    'https://www.dnsleaktest.com/what-is-my-dns-server',
                    proxies=proxies,
                    timeout=10
                )
                # Парсинг результатов DNS
                # TODO: Реализовать парсинг HTML для извлечения DNS серверов
                tests['dns_leak'] = False
                
            except Exception as e:
                logger.error(f"Ошибка теста DNS: {e}")
            
            # Получение заголовков
            try:
                response = requests.get(
                    'https://httpbin.org/headers',
                    proxies=proxies,
                    timeout=10
                )
                tests['headers'] = response.json().get('headers', {})
                
            except Exception as e:
                logger.error(f"Ошибка получения заголовков: {e}")
            
            return tests
            
        except Exception as e:
            logger.error(f"Ошибка тестирования анонимности: {e}")
            return tests
    
    def _get_request_proxies(self) -> Dict[str, str]:
        """Получение настроек прокси для requests"""
        proxies = {}
        
        for node in self.active_chain:
            if node.node_type == RouteType.TOR and node.status == RouteStatus.ACTIVE:
                proxies = {
                    'http': f'socks5://127.0.0.1:{node.port}',
                    'https': f'socks5://127.0.0.1:{node.port}'
                }
                break
            elif node.node_type == RouteType.SSH and node.status == RouteStatus.ACTIVE:
                proxies = {
                    'http': f'socks5://127.0.0.1:{node.port}',
                    'https': f'socks5://127.0.0.1:{node.port}'
                }
                break
            elif node.node_type == RouteType.SHADOWSOCKS and node.status == RouteStatus.ACTIVE:
                proxies = {
                    'http': f'socks5://127.0.0.1:{node.port}',
                    'https': f'socks5://127.0.0.1:{node.port}'
                }
                break
        
        return proxies
    
    def optimize_chain(self) -> List[RouteNode]:
        """Оптимизация цепочки для производительности"""
        optimized = []
        
        # Анализ и оптимизация порядка узлов
        # Приоритеты: 1. VPN, 2. SSH/Shadowsocks, 3. Tor, 4. ProxyChains
        priority_map = {
            RouteType.VPN: 1,
            RouteType.WIREGUARD: 1,
            RouteType.SSH: 2,
            RouteType.SHADOWSOCKS: 2,
            RouteType.TOR: 3,
            RouteType.I2P: 3,
            RouteType.PROXYCHAINS: 4,
            RouteType.SSL: 0
        }
        
        # Сортировка по приоритету
        sorted_nodes = sorted(
            self.routes,
            key=lambda n: priority_map.get(n.node_type, 5)
        )
        
        # Удаление дублирующихся типов
        seen_types = set()
        for node in sorted_nodes:
            if node.node_type not in seen_types:
                optimized.append(node)
                seen_types.add(node.node_type)
        
        logger.info(f"Цепочка оптимизирована: {[n.node_type.name for n in optimized]}")
        return optimized
    
    def emergency_shutdown(self):
        """Экстренное отключение всех соединений"""
        logger.warning("ЭКСТРЕННОЕ ОТКЛЮЧЕНИЕ ВСЕХ СОЕДИНЕНИЙ!")
        
        # Немедленная остановка всех процессов
        for node in self.active_chain:
            try:
                if node.pid:
                    os.kill(node.pid, 9)  # SIGKILL
                if node.process:
                    node.process.kill()
            except:
                pass
        
        # Очистка правил iptables (восстановление дефолтных)
        subprocess.run(['iptables', '-F'], capture_output=True)
        subprocess.run(['iptables', '-X'], capture_output=True)
        subprocess.run(['iptables', '-P', 'INPUT', 'ACCEPT'], capture_output=True)
        subprocess.run(['iptables', '-P', 'OUTPUT', 'ACCEPT'], capture_output=True)
        subprocess.run(['iptables', '-P', 'FORWARD', 'ACCEPT'], capture_output=True)
        
        # Отключение всех VPN интерфейсов
        for interface in ['tun0', 'tun1', 'wg0', 'wg1']:
            subprocess.run(['ip', 'link', 'set', interface, 'down'], capture_output=True)
        
        # Остановка служб
        for service in ['tor', 'openvpn', 'stunnel4', 'shadowsocks-libev']:
            subprocess.run(['systemctl', 'stop', service], capture_output=True)
        
        # Очистка
        self.active_chain = []
        self.routes = []
        
        logger.info("Экстренное отключение завершено")
    
    def _save_pid(self, service: str, pid: int):
        """Сохранение PID процесса"""
        pid_file = Path(f"{self.paths['pid_dir']}/{service}.pid")
        pid_file.write_text(str(pid))
    
    def _start_monitoring(self):
        """Запуск мониторинга состояния"""
        self.monitoring_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitoring_thread.start()
    
    def _monitor_loop(self):
        """Цикл мониторинга"""
        while not self.stop_monitoring.is_set():
            try:
                with self.lock:
                    # Обновление статистики uptime
                    if self.stats['start_time']:
                        self.stats['uptime'] = time.time() - self.stats['start_time']
                    
                    for node in self.active_chain:
                        if node.status == RouteStatus.ACTIVE:
                            # Проверка жизнеспособности узла
                            if node.process and node.process.poll() is not None:
                                logger.warning(f"Узел {node.node_type.name} неожиданно завершился")
                                node.status = RouteStatus.ERROR
                                
                                # Попытка переподключения если включено
                                if self.config['settings'].get('auto_reconnect'):
                                    logger.info(f"Попытка переподключения {node.node_type.name}...")
                                    if self._start_node(node):
                                        logger.info(f"{node.node_type.name} успешно переподключен")
                                    else:
                                        logger.error(f"Не удалось переподключить {node.node_type.name}")
                            
                            # Проверка доступности портов
                            if node.port:
                                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                                sock.settimeout(1)
                                if sock.connect_ex(('127.0.0.1', node.port)) != 0:
                                    logger.warning(f"Порт {node.port} узла {node.node_type.name} недоступен")
                                sock.close()
                    
                    # Сбор статистики
                    self._update_stats()
                
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Ошибка в мониторинге: {e}")
    
    def _update_stats(self):
        """Обновление статистики соединений"""
        try:
            import psutil
            
            # Общая статистика сети
            net_io = psutil.net_io_counters()
            self.stats['bytes_sent'] = net_io.bytes_sent
            self.stats['bytes_received'] = net_io.bytes_recv
            
            # Количество активных соединений
            connections = psutil.net_connections()
            self.stats['connections_total'] = len(connections)
            
        except Exception as e:
            logger.debug(f"Не удалось обновить статистику: {e}")
    
    def cleanup(self):
        """Очистка ресурсов"""
        self.stop_monitoring.set()
        self.stop_chain()
        self.executor.shutdown(wait=True)
        logger.info("RouteManager очищен")


# Вспомогательные функции
def test_route_manager():
    """Тестирование менеджера маршрутов"""
    manager = RouteManager()
    
    # Построение цепочки
    chain = manager.build_chain("max_anon")
    print(f"Построена цепочка: {[n.node_type.name for n in chain]}")
    
    # Запуск цепочки
    if manager.start_chain():
        print("Цепочка запущена успешно")
        
        # Получение статуса
        status = manager.get_chain_status()
        print(f"Статус: {json.dumps(status, indent=2)}")
        
        # Пауза
        time.sleep(10)
        
        # Остановка
        manager.stop_chain()
    
    manager.cleanup()


if __name__ == "__main__":
    test_route_manager()
