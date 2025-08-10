#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Модуль управления файрволом и KillSwitch для AnonShield
Обеспечивает защиту от утечек трафика и контроль сетевых соединений
"""

import os
import sys
import time
import json
import subprocess
import threading
import ipaddress
import logging
import socket
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set, Any
from dataclasses import dataclass, field
from enum import Enum, auto
from datetime import datetime, timedelta
import hashlib
import secrets
import struct
import random
import shutil
import base64
from collections import deque, defaultdict
from typing import Deque
import numpy as np

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class FirewallBackend(Enum):
    """Поддерживаемые бэкенды файрвола"""
    IPTABLES = "iptables"
    NFTABLES = "nftables"
    UFW = "ufw"
    FIREWALLD = "firewalld"


class RuleAction(Enum):
    """Действия для правил файрвола"""
    ACCEPT = "ACCEPT"
    DROP = "DROP"
    REJECT = "REJECT"
    LOG = "LOG"
    MASQUERADE = "MASQUERADE"
    SNAT = "SNAT"
    DNAT = "DNAT"


class RuleDirection(Enum):
    """Направление трафика"""
    INPUT = "INPUT"
    OUTPUT = "OUTPUT"
    FORWARD = "FORWARD"


@dataclass
class FirewallRule:
    """Правило файрвола"""
    rule_id: str
    chain: RuleDirection
    action: RuleAction
    protocol: Optional[str] = None
    source: Optional[str] = None
    destination: Optional[str] = None
    sport: Optional[int] = None
    dport: Optional[int] = None
    interface: Optional[str] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    comment: Optional[str] = None
    priority: int = 0
    persistent: bool = False
    created_at: datetime = field(default_factory=datetime.now)
    
    def to_iptables_cmd(self) -> List[str]:
        """Преобразование в команду iptables"""
        cmd = []
        
        # Протокол
        if self.protocol:
            cmd.extend(['-p', self.protocol])
        
        # Источник
        if self.source:
            cmd.extend(['-s', self.source])
        
        # Назначение
        if self.destination:
            cmd.extend(['-d', self.destination])
        
        # Порты
        if self.sport:
            cmd.extend(['--sport', str(self.sport)])
        if self.dport:
            cmd.extend(['--dport', str(self.dport)])
        
        # Интерфейс
        if self.interface:
            if self.chain == RuleDirection.INPUT:
                cmd.extend(['-i', self.interface])
            elif self.chain == RuleDirection.OUTPUT:
                cmd.extend(['-o', self.interface])
        
        # UID/GID
        if self.uid is not None:
            cmd.extend(['-m', 'owner', '--uid-owner', str(self.uid)])
        if self.gid is not None:
            cmd.extend(['-m', 'owner', '--gid-owner', str(self.gid)])
        
        # Комментарий
        if self.comment:
            cmd.extend(['-m', 'comment', '--comment', self.comment])
        
        # Действие
        cmd.extend(['-j', self.action.value])
        
        return cmd
    
    def to_nftables_rule(self) -> str:
        """Преобразование в правило nftables"""
        rule_parts = []
        
        if self.protocol:
            rule_parts.append(f"ip protocol {self.protocol}")
        
        if self.source:
            rule_parts.append(f"ip saddr {self.source}")
        
        if self.destination:
            rule_parts.append(f"ip daddr {self.destination}")
        
        if self.sport:
            rule_parts.append(f"{self.protocol} sport {self.sport}")
        
        if self.dport:
            rule_parts.append(f"{self.protocol} dport {self.dport}")
        
        if self.interface:
            if self.chain == RuleDirection.INPUT:
                rule_parts.append(f"iifname {self.interface}")
            elif self.chain == RuleDirection.OUTPUT:
                rule_parts.append(f"oifname {self.interface}")
        
        if self.uid is not None:
            rule_parts.append(f"meta skuid {self.uid}")
        
        # Действие
        action = self.action.value.lower()
        if action == "accept":
            rule_parts.append("accept")
        elif action == "drop":
            rule_parts.append("drop")
        elif action == "reject":
            rule_parts.append("reject")
        
        return " ".join(rule_parts)


class KillSwitch:
    """Управление KillSwitch - блокировка утечек трафика"""
    
    def __init__(self, backend: FirewallBackend = FirewallBackend.IPTABLES):
        self.backend = backend
        self.enabled = False
        self.rules: List[FirewallRule] = []
        self.backup_rules: List[str] = []
        self.lock = threading.RLock()
        
        # Конфигурация
        self.config = {
            'allow_lan': True,
            'allow_localhost': True,
            'allow_dhcp': True,
            'allow_ipv6': False,
            'block_on_disconnect': True,
            'whitelist_ips': [],
            'whitelist_ports': [],
            'vpn_interfaces': ['tun0', 'tun1', 'wg0', 'wg1'],
            'tor_ports': [9050, 9051],
            'dns_servers': ['1.1.1.1', '1.0.0.1', '9.9.9.9']
        }
        
        # Проверка прав
        if os.geteuid() != 0:
            logger.warning("KillSwitch требует права root для полной функциональности")
        
        # Определение доступного бэкенда
        self._detect_backend()
        
        # Инициализация
        self._init_backend()
    
    def _detect_backend(self):
        """Автоматическое определение доступного бэкенда"""
        backends_check = [
            (FirewallBackend.NFTABLES, ['nft', '-v']),
            (FirewallBackend.IPTABLES, ['iptables', '-V']),
            (FirewallBackend.UFW, ['ufw', 'version']),
            (FirewallBackend.FIREWALLD, ['firewall-cmd', '--version'])
        ]
        
        for backend, cmd in backends_check:
            try:
                result = subprocess.run(cmd, capture_output=True)
                if result.returncode == 0:
                    self.backend = backend
                    logger.info(f"Используется бэкенд: {backend.value}")
                    return
            except:
                continue
        
        logger.error("Не найден поддерживаемый файрвол")
        self.backend = FirewallBackend.IPTABLES
    
    def _init_backend(self):
        """Инициализация выбранного бэкенда"""
        if self.backend == FirewallBackend.NFTABLES:
            self._init_nftables()
        elif self.backend == FirewallBackend.IPTABLES:
            self._init_iptables()
        elif self.backend == FirewallBackend.UFW:
            self._init_ufw()
        elif self.backend == FirewallBackend.FIREWALLD:
            self._init_firewalld()
    
    def _init_iptables(self):
        """Инициализация iptables"""
        try:
            # Создание цепочек для AnonShield
            chains = ['ANONSHIELD_IN', 'ANONSHIELD_OUT', 'ANONSHIELD_FWD']
            
            for chain in chains:
                # Проверка существования цепочки
                check_cmd = ['iptables', '-L', chain, '-n']
                result = subprocess.run(check_cmd, capture_output=True)
                
                if result.returncode != 0:
                    # Создание цепочки
                    create_cmd = ['iptables', '-N', chain]
                    subprocess.run(create_cmd, capture_output=True)
                    logger.info(f"Создана цепочка {chain}")
            
        except Exception as e:
            logger.error(f"Ошибка инициализации iptables: {e}")
    
    def _init_nftables(self):
        """Инициализация nftables"""
        try:
            # Создание таблицы для AnonShield
            nft_init = """
            table inet anonshield {
                chain input {
                    type filter hook input priority 0; policy accept;
                }
                chain output {
                    type filter hook output priority 0; policy accept;
                }
                chain forward {
                    type filter hook forward priority 0; policy accept;
                }
            }
            """
            
            # Применение конфигурации
            process = subprocess.Popen(
                ['nft', '-f', '-'],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            stdout, stderr = process.communicate(input=nft_init)
            
            if process.returncode == 0:
                logger.info("Таблица nftables создана")
            else:
                logger.error(f"Ошибка создания таблицы nftables: {stderr}")
                
        except Exception as e:
            logger.error(f"Ошибка инициализации nftables: {e}")
    
    def _init_ufw(self):
        """Инициализация ufw"""
        try:
            # Включение ufw если выключен
            subprocess.run(['ufw', '--force', 'enable'], capture_output=True)
            logger.info("UFW инициализирован")
        except Exception as e:
            logger.error(f"Ошибка инициализации ufw: {e}")
    
    def _init_firewalld(self):
        """Инициализация firewalld"""
        try:
            # Создание зоны для AnonShield
            subprocess.run(['firewall-cmd', '--permanent', '--new-zone=anonshield'], capture_output=True)
            subprocess.run(['firewall-cmd', '--reload'], capture_output=True)
            logger.info("Firewalld зона создана")
        except Exception as e:
            logger.error(f"Ошибка инициализации firewalld: {e}")
    
    def enable(self, interfaces: List[str] = None) -> bool:
        """Включение KillSwitch"""
        with self.lock:
            try:
                if self.enabled:
                    logger.warning("KillSwitch уже включен")
                    return True
                
                logger.info("Включение KillSwitch...")
                
                # Сохранение текущих правил
                self._backup_rules()
                
                # Применение правил KillSwitch
                if interfaces:
                    self.config['vpn_interfaces'] = interfaces
                
                # Блокировка всего трафика кроме разрешенного
                self._apply_killswitch_rules()
                
                self.enabled = True
                logger.info("KillSwitch включен")
                return True
                
            except Exception as e:
                logger.error(f"Ошибка включения KillSwitch: {e}")
                self._restore_rules()
                return False
    
    def disable(self) -> bool:
        """Отключение KillSwitch"""
        with self.lock:
            try:
                if not self.enabled:
                    logger.warning("KillSwitch уже отключен")
                    return True
                
                logger.info("Отключение KillSwitch...")
                
                # Удаление правил KillSwitch
                self._remove_killswitch_rules()
                
                # Восстановление исходных правил
                self._restore_rules()
                
                self.enabled = False
                logger.info("KillSwitch отключен")
                return True
                
            except Exception as e:
                logger.error(f"Ошибка отключения KillSwitch: {e}")
                return False
    
    def _apply_killswitch_rules(self):
        """Применение правил KillSwitch"""
        if self.backend == FirewallBackend.IPTABLES:
            self._apply_iptables_killswitch()
        elif self.backend == FirewallBackend.NFTABLES:
            self._apply_nftables_killswitch()
        elif self.backend == FirewallBackend.UFW:
            self._apply_ufw_killswitch()
        elif self.backend == FirewallBackend.FIREWALLD:
            self._apply_firewalld_killswitch()
    
    def _apply_iptables_killswitch(self):
        """Применение KillSwitch через iptables"""
        try:
            # Сброс политик по умолчанию
            subprocess.run(['iptables', '-P', 'INPUT', 'DROP'], capture_output=True)
            subprocess.run(['iptables', '-P', 'OUTPUT', 'DROP'], capture_output=True)
            subprocess.run(['iptables', '-P', 'FORWARD', 'DROP'], capture_output=True)
            
            # Разрешение localhost
            if self.config['allow_localhost']:
                self._add_iptables_rule(['-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT'])
            
            # Разрешение LAN
            if self.config['allow_lan']:
                lan_ranges = ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12']
                for lan in lan_ranges:
                    self._add_iptables_rule(['-A', 'INPUT', '-s', lan, '-j', 'ACCEPT'])
                    self._add_iptables_rule(['-A', 'OUTPUT', '-d', lan, '-j', 'ACCEPT'])
            
            # Разрешение DHCP
            if self.config['allow_dhcp']:
                self._add_iptables_rule(['-A', 'OUTPUT', '-p', 'udp', '--dport', '67:68', '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'INPUT', '-p', 'udp', '--sport', '67:68', '-j', 'ACCEPT'])
            
            # Разрешение трафика через VPN интерфейсы
            for interface in self.config['vpn_interfaces']:
                self._add_iptables_rule(['-A', 'INPUT', '-i', interface, '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'OUTPUT', '-o', interface, '-j', 'ACCEPT'])
            
            # Разрешение Tor портов
            for port in self.config['tor_ports']:
                self._add_iptables_rule(['-A', 'OUTPUT', '-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
            
            # Разрешение DNS
            for dns in self.config['dns_servers']:
                self._add_iptables_rule(['-A', 'OUTPUT', '-d', dns, '-p', 'udp', '--dport', '53', '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'OUTPUT', '-d', dns, '-p', 'tcp', '--dport', '53', '-j', 'ACCEPT'])
            
            # Разрешение белого списка IP
            for ip in self.config['whitelist_ips']:
                self._add_iptables_rule(['-A', 'OUTPUT', '-d', ip, '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'INPUT', '-s', ip, '-j', 'ACCEPT'])
            
            # Разрешение белого списка портов
            for port in self.config['whitelist_ports']:
                self._add_iptables_rule(['-A', 'OUTPUT', '-p', 'tcp', '--dport', str(port), '-j', 'ACCEPT'])
                self._add_iptables_rule(['-A', 'OUTPUT', '-p', 'udp', '--dport', str(port), '-j', 'ACCEPT'])
            
            # Блокировка IPv6 если отключен
            if not self.config['allow_ipv6']:
                subprocess.run(['ip6tables', '-P', 'INPUT', 'DROP'], capture_output=True)
                subprocess.run(['ip6tables', '-P', 'OUTPUT', 'DROP'], capture_output=True)
                subprocess.run(['ip6tables', '-P', 'FORWARD', 'DROP'], capture_output=True)
            
            # Логирование заблокированного трафика
            self._add_iptables_rule(['-A', 'INPUT', '-j', 'LOG', '--log-prefix', '[ANONSHIELD-BLOCKED-IN] '])
            self._add_iptables_rule(['-A', 'OUTPUT', '-j', 'LOG', '--log-prefix', '[ANONSHIELD-BLOCKED-OUT] '])
            
            logger.info("Правила KillSwitch применены через iptables")
            
        except Exception as e:
            logger.error(f"Ошибка применения iptables правил: {e}")
            raise
    
    def _apply_nftables_killswitch(self):
        """Применение KillSwitch через nftables"""
        try:
            nft_rules = """
            flush table inet anonshield
            
            table inet anonshield {
                chain input {
                    type filter hook input priority 0; policy drop;
                    
                    # Localhost
                    iif lo accept
                    
                    # LAN
                    ip saddr { 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 } accept
                    
                    # VPN interfaces
                    iifname { tun0, tun1, wg0, wg1 } accept
                    
                    # DHCP
                    udp sport { 67, 68 } accept
                    
                    # Log dropped
                    log prefix "[ANONSHIELD-BLOCKED-IN] "
                }
                
                chain output {
                    type filter hook output priority 0; policy drop;
                    
                    # Localhost
                    oif lo accept
                    
                    # LAN
                    ip daddr { 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 } accept
                    
                    # VPN interfaces
                    oifname { tun0, tun1, wg0, wg1 } accept
                    
                    # DHCP
                    udp dport { 67, 68 } accept
                    
                    # DNS
                    ip daddr { 1.1.1.1, 1.0.0.1, 9.9.9.9 } udp dport 53 accept
                    ip daddr { 1.1.1.1, 1.0.0.1, 9.9.9.9 } tcp dport 53 accept
                    
                    # Tor
                    tcp dport { 9050, 9051 } accept
                    
                    # Log dropped
                    log prefix "[ANONSHIELD-BLOCKED-OUT] "
                }
                
                chain forward {
                    type filter hook forward priority 0; policy drop;
                    log prefix "[ANONSHIELD-BLOCKED-FWD] "
                }
            }
            """
            
            process = subprocess.Popen(
                ['nft', '-f', '-'],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            stdout, stderr = process.communicate(input=nft_rules)
            
            if process.returncode == 0:
                logger.info("Правила KillSwitch применены через nftables")
            else:
                logger.error(f"Ошибка применения nftables правил: {stderr}")
                raise Exception(stderr)
                
        except Exception as e:
            logger.error(f"Ошибка применения nftables правил: {e}")
            raise
    
    def _apply_ufw_killswitch(self):
        """Применение KillSwitch через ufw"""
        try:
            # Сброс правил
            subprocess.run(['ufw', '--force', 'reset'], capture_output=True)
            
            # Установка политик по умолчанию
            subprocess.run(['ufw', 'default', 'deny', 'incoming'], capture_output=True)
            subprocess.run(['ufw', 'default', 'deny', 'outgoing'], capture_output=True)
            subprocess.run(['ufw', 'default', 'deny', 'forward'], capture_output=True)
            
            # Разрешение localhost
            subprocess.run(['ufw', 'allow', 'out', 'on', 'lo'], capture_output=True)
            subprocess.run(['ufw', 'allow', 'in', 'on', 'lo'], capture_output=True)
            
            # Разрешение VPN интерфейсов
            for interface in self.config['vpn_interfaces']:
                subprocess.run(['ufw', 'allow', 'out', 'on', interface], capture_output=True)
                subprocess.run(['ufw', 'allow', 'in', 'on', interface], capture_output=True)
            
            # Разрешение DNS
            for dns in self.config['dns_servers']:
                subprocess.run(['ufw', 'allow', 'out', 'to', dns, 'port', '53'], capture_output=True)
            
            # Включение ufw
            subprocess.run(['ufw', '--force', 'enable'], capture_output=True)
            
            logger.info("Правила KillSwitch применены через ufw")
            
        except Exception as e:
            logger.error(f"Ошибка применения ufw правил: {e}")
            raise
    
    def _apply_firewalld_killswitch(self):
        """Применение KillSwitch через firewalld"""
        try:
            # Установка зоны по умолчанию
            subprocess.run(['firewall-cmd', '--set-default-zone=drop'], capture_output=True)
            
            # Настройка зоны anonshield
            for interface in self.config['vpn_interfaces']:
                subprocess.run(['firewall-cmd', '--zone=anonshield', '--add-interface=' + interface], capture_output=True)
            
            # Разрешение необходимых сервисов
            subprocess.run(['firewall-cmd', '--zone=anonshield', '--add-service=dhcp'], capture_output=True)
            
            # Разрешение DNS
            for dns in self.config['dns_servers']:
                subprocess.run(['firewall-cmd', '--zone=anonshield', '--add-rich-rule',
                              f'rule family="ipv4" destination address="{dns}" port port="53" protocol="udp" accept'],
                              capture_output=True)
            
            # Применение изменений
            subprocess.run(['firewall-cmd', '--reload'], capture_output=True)
            
            logger.info("Правила KillSwitch применены через firewalld")
            
        except Exception as e:
            logger.error(f"Ошибка применения firewalld правил: {e}")
            raise
    
    def _remove_killswitch_rules(self):
        """Удаление правил KillSwitch"""
        if self.backend == FirewallBackend.IPTABLES:
            # Восстановление политик по умолчанию
            subprocess.run(['iptables', '-P', 'INPUT', 'ACCEPT'], capture_output=True)
            subprocess.run(['iptables', '-P', 'OUTPUT', 'ACCEPT'], capture_output=True)
            subprocess.run(['iptables', '-P', 'FORWARD', 'ACCEPT'], capture_output=True)
            
            # Очистка правил
            subprocess.run(['iptables', '-F'], capture_output=True)
            subprocess.run(['iptables', '-X', 'ANONSHIELD_IN'], capture_output=True)
            subprocess.run(['iptables', '-X', 'ANONSHIELD_OUT'], capture_output=True)
            subprocess.run(['iptables', '-X', 'ANONSHIELD_FWD'], capture_output=True)
            
            # IPv6
            subprocess.run(['ip6tables', '-P', 'INPUT', 'ACCEPT'], capture_output=True)
            subprocess.run(['ip6tables', '-P', 'OUTPUT', 'ACCEPT'], capture_output=True)
            subprocess.run(['ip6tables', '-P', 'FORWARD', 'ACCEPT'], capture_output=True)
            
        elif self.backend == FirewallBackend.NFTABLES:
            subprocess.run(['nft', 'delete', 'table', 'inet', 'anonshield'], capture_output=True)
            
        elif self.backend == FirewallBackend.UFW:
            subprocess.run(['ufw', '--force', 'disable'], capture_output=True)
            subprocess.run(['ufw', '--force', 'reset'], capture_output=True)
            
        elif self.backend == FirewallBackend.FIREWALLD:
            subprocess.run(['firewall-cmd', '--set-default-zone=public'], capture_output=True)
            subprocess.run(['firewall-cmd', '--reload'], capture_output=True)
    
    def _backup_rules(self):
        """Сохранение текущих правил файрвола"""
        try:
            if self.backend == FirewallBackend.IPTABLES:
                result = subprocess.run(['iptables-save'], capture_output=True, text=True)
                self.backup_rules = result.stdout.splitlines()
                
                # Сохранение в файл
                backup_file = Path('/tmp/anonshield_iptables_backup.rules')
                backup_file.write_text(result.stdout)
                
            elif self.backend == FirewallBackend.NFTABLES:
                result = subprocess.run(['nft', 'list', 'ruleset'], capture_output=True, text=True)
                self.backup_rules = result.stdout.splitlines()
                
                backup_file = Path('/tmp/anonshield_nftables_backup.rules')
                backup_file.write_text(result.stdout)
                
            logger.info("Правила файрвола сохранены")
            
        except Exception as e:
            logger.error(f"Ошибка сохранения правил: {e}")
    
    def _restore_rules(self):
        """Восстановление сохраненных правил"""
        try:
            if self.backend == FirewallBackend.IPTABLES:
                backup_file = Path('/tmp/anonshield_iptables_backup.rules')
                if backup_file.exists():
                    subprocess.run(['iptables-restore'], 
                                 stdin=open(backup_file, 'r'),
                                 capture_output=True)
                    logger.info("Правила iptables восстановлены")
                    
            elif self.backend == FirewallBackend.NFTABLES:
                backup_file = Path('/tmp/anonshield_nftables_backup.rules')
                if backup_file.exists():
                    subprocess.run(['nft', '-f', str(backup_file)],
                                 capture_output=True)
                    logger.info("Правила nftables восстановлены")
                    
        except Exception as e:
            logger.error(f"Ошибка восстановления правил: {e}")
    
    def _add_iptables_rule(self, rule_args: List[str]):
        """Добавление правила iptables"""
        cmd = ['iptables'] + rule_args
        result = subprocess.run(cmd, capture_output=True)
        if result.returncode != 0:
            logger.warning(f"Не удалось добавить правило: {' '.join(cmd)}")
    
    def add_whitelist_ip(self, ip: str) -> bool:
        """Добавление IP в белый список"""
        try:
            # Валидация IP
            ipaddress.ip_address(ip)
            
            if ip not in self.config['whitelist_ips']:
                self.config['whitelist_ips'].append(ip)
                
                # Применение правила если KillSwitch активен
                if self.enabled:
                    if self.backend == FirewallBackend.IPTABLES:
                        self._add_iptables_rule(['-I', 'OUTPUT', '1', '-d', ip, '-j', 'ACCEPT'])
                        self._add_iptables_rule(['-I', 'INPUT', '1', '-s', ip, '-j', 'ACCEPT'])
                
                logger.info(f"IP {ip} добавлен в белый список")
                return True
                
        except Exception as e:
            logger.error(f"Ошибка добавления IP в белый список: {e}")
            return False
    
    def remove_whitelist_ip(self, ip: str) -> bool:
        """Удаление IP из белого списка"""
        try:
            if ip in self.config['whitelist_ips']:
                self.config['whitelist_ips'].remove(ip)
                
                # Удаление правила если KillSwitch активен
                if self.enabled:
                    if self.backend == FirewallBackend.IPTABLES:
                        subprocess.run(['iptables', '-D', 'OUTPUT', '-d', ip, '-j', 'ACCEPT'], capture_output=True)
                        subprocess.run(['iptables', '-D', 'INPUT', '-s', ip, '-j', 'ACCEPT'], capture_output=True)
                
                logger.info(f"IP {ip} удален из белого списка")
                return True
                
        except Exception as e:
            logger.error(f"Ошибка удаления IP из белого списка: {e}")
            return False
    
    def get_status(self) -> Dict[str, Any]:
        """Получение статуса KillSwitch"""
        return {
            'enabled': self.enabled,
            'backend': self.backend.value,
            'config': self.config,
            'rules_count': len(self.rules),
            'blocked_connections': self._get_blocked_connections()
        }
    
    def _get_blocked_connections(self) -> int:
        """Получение количества заблокированных соединений"""
        try:
            if self.backend == FirewallBackend.IPTABLES:
                result = subprocess.run(['iptables', '-L', '-v', '-n'], 
                                      capture_output=True, text=True)
                # Парсинг вывода для подсчета заблокированных пакетов
                blocked = 0
                for line in result.stdout.splitlines():
                    if 'DROP' in line or 'REJECT' in line:
                        parts = line.split()
                        if parts and parts[0].isdigit():
                            blocked += int(parts[0])
                return blocked
        except:
            return 0


class NetworkMonitor:
    """Мониторинг сетевой активности"""
    
    def __init__(self):
        self.connections: List[Dict] = []
        self.suspicious_ips: Set[str] = set()
        self.dns_queries: List[Dict] = []
        self.lock = threading.RLock()
        self.monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        
        # Списки блокировки
        self.blocklists = {
            'malware': [],
            'ads': [],
            'trackers': [],
            'miners': []
        }
        
        # Статистика
        self.stats = {
            'total_connections': 0,
            'blocked_connections': 0,
            'suspicious_detected': 0,
            'dns_queries': 0,
            'data_leaked': 0
        }
    
    def start_monitoring(self):
        """Запуск мониторинга"""
        if not self.monitoring:
            self.monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self.monitor_thread.start()
            logger.info("Мониторинг сети запущен")
    
    def stop_monitoring(self):
        """Остановка мониторинга"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("Мониторинг сети остановлен")
    
    def _monitor_loop(self):
        """Основной цикл мониторинга"""
        while self.monitoring:
            try:
                # Мониторинг соединений
                self._check_connections()
                
                # Проверка DNS
                self._check_dns_leaks()
                
                # Проверка подозрительной активности
                self._detect_suspicious_activity()
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Ошибка в мониторинге: {e}")
    
    def _check_connections(self):
        """Проверка активных соединений"""
        try:
            import psutil
            
            connections = []
            for conn in psutil.net_connections():
                if conn.status == 'ESTABLISHED':
                    conn_info = {
                        'local': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                        'remote': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        'status': conn.status,
                        'pid': conn.pid
                    }
                    
                    # Проверка на подозрительные IP
                    if conn.raddr:
                        if self._is_suspicious_ip(conn.raddr.ip):
                            self.suspicious_ips.add(conn.raddr.ip)
                            self.stats['suspicious_detected'] += 1
                            logger.warning(f"Обнаружено подозрительное соединение: {conn.raddr.ip}")
                    
                    connections.append(conn_info)
            
            with self.lock:
                self.connections = connections
                self.stats['total_connections'] = len(connections)
                
        except Exception as e:
            logger.error(f"Ошибка проверки соединений: {e}")
    
    def _check_dns_leaks(self):
        """Проверка DNS утечек"""
        try:
            # Проверка используемых DNS серверов
            result = subprocess.run(['resolvectl', 'status'], 
                                  capture_output=True, text=True)
            
            if result.returncode == 0:
                # Парсинг DNS серверов
                dns_servers = []
                for line in result.stdout.splitlines():
                    if 'DNS Servers:' in line:
                        servers = line.split(':', 1)[1].strip().split()
                        dns_servers.extend(servers)
                
                # Проверка на утечки
                safe_dns = ['1.1.1.1', '1.0.0.1', '9.9.9.9', '8.8.8.8', '8.8.4.4']
                for dns in dns_servers:
                    if dns not in safe_dns and not dns.startswith('127.'):
                        logger.warning(f"Обнаружена потенциальная DNS утечка: {dns}")
                        
        except Exception as e:
            logger.debug(f"Не удалось проверить DNS: {e}")
    
    def _detect_suspicious_activity(self):
        """Обнаружение подозрительной активности"""
        try:
            # Проверка необычных портов
            unusual_ports = [22, 23, 445, 3389, 5900]  # SSH, Telnet, SMB, RDP, VNC
            
            for conn in self.connections:
                if conn.get('remote'):
                    remote_parts = conn['remote'].split(':')
                    if len(remote_parts) == 2:
                        port = int(remote_parts[1])
                        if port in unusual_ports:
                            logger.warning(f"Обнаружено соединение на необычный порт: {port}")
                            
        except Exception as e:
            logger.debug(f"Ошибка обнаружения подозрительной активности: {e}")
    
    def _is_suspicious_ip(self, ip: str) -> bool:
        """Проверка IP на подозрительность"""
        try:
            # Проверка по блок-листам
            for blocklist in self.blocklists.values():
                if ip in blocklist:
                    return True
            
            # Проверка приватных IP (не должны быть в external соединениях)
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private and not ip_obj.is_loopback:
                # Приватный IP во внешних соединениях подозрителен
                pass
            
            return False
            
        except:
            return False
    
    def update_blocklists(self):
        """Обновление списков блокировки"""
        blocklist_urls = {
            'malware': 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
            'ads': 'https://someonewhocares.org/hosts/zero/hosts',
            'trackers': 'https://raw.githubusercontent.com/notracking/hosts-blocklists/master/dnscrypt-proxy/dnscrypt-proxy.blacklist.txt'
        }
        
        for category, url in blocklist_urls.items():
            try:
                import requests
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    # Парсинг IP адресов
                    ips = []
                    for line in response.text.splitlines():
                        if line and not line.startswith('#'):
                            parts = line.split()
                            if parts and self._is_valid_ip(parts[0]):
                                ips.append(parts[0])
                    
                    self.blocklists[category] = ips
                    logger.info(f"Обновлен блок-лист {category}: {len(ips)} записей")
                    
            except Exception as e:
                logger.error(f"Ошибка обновления блок-листа {category}: {e}")
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Проверка валидности IP адреса"""
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Получение статистики мониторинга"""
        with self.lock:
            return {
                'stats': self.stats.copy(),
                'active_connections': len(self.connections),
                'suspicious_ips': list(self.suspicious_ips),
                'monitoring': self.monitoring
            }


class DNSProtection:
    """Защита DNS и предотвращение утечек"""
    
    def __init__(self):
        self.enabled = False
        self.dns_servers = []
        self.original_resolv = None
        self.dnscrypt_process = None
        
        # Конфигурация
        self.config = {
            'use_dnscrypt': True,
            'use_doh': False,
            'use_dot': False,
            'dns_servers': [
                {'name': 'Cloudflare', 'ip': '1.1.1.1', 'doh': 'https://cloudflare-dns.com/dns-query'},
                {'name': 'Quad9', 'ip': '9.9.9.9', 'doh': 'https://dns.quad9.net/dns-query'},
                {'name': 'NextDNS', 'ip': '45.90.28.123', 'doh': 'https://dns.nextdns.io'}
            ],
            'block_trackers': True,
            'block_ads': True
        }
    
    def enable(self) -> bool:
        """Включение защиты DNS"""
        try:
            if self.enabled:
                return True
            
            logger.info("Включение защиты DNS...")
            
            # Сохранение оригинального resolv.conf
            self._backup_resolv_conf()
            
            # Настройка защищенного DNS
            if self.config['use_dnscrypt']:
                self._setup_dnscrypt()
            elif self.config['use_doh']:
                self._setup_doh()
            elif self.config['use_dot']:
                self._setup_dot()
            else:
                self._setup_standard_dns()
            
            # Блокировка изменений resolv.conf
            self._protect_resolv_conf()
            
            self.enabled = True
            logger.info("Защита DNS включена")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка включения защиты DNS: {e}")
            return False
    
    def disable(self) -> bool:
        """Отключение защиты DNS"""
        try:
            if not self.enabled:
                return True
            
            logger.info("Отключение защиты DNS...")
            
            # Остановка DNSCrypt если запущен
            if self.dnscrypt_process:
                self.dnscrypt_process.terminate()
                self.dnscrypt_process = None
            
            # Восстановление оригинального resolv.conf
            self._restore_resolv_conf()
            
            self.enabled = False
            logger.info("Защита DNS отключена")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка отключения защиты DNS: {e}")
            return False
    
    def _setup_dnscrypt(self):
        """Настройка DNSCrypt"""
        try:
            # Конфигурация DNSCrypt
            dnscrypt_config = """
[main]
listen_addresses = ['127.0.0.1:53']
server_names = ['cloudflare', 'quad9-dnscrypt-ip4-filter-pri']
ipv6_servers = false
require_dnssec = true
require_nolog = true
require_nofilter = false
cache = true
cache_size = 4096
cache_min_ttl = 600
cache_max_ttl = 86400

[query_log]
file = '/var/log/anonshield/dnscrypt-query.log'
format = 'tsv'

[blocked_names]
blocked_names_file = '/etc/anonshield/dnscrypt-blocked.txt'
            """
            
            config_path = Path('/etc/dnscrypt-proxy/anonshield.toml')
            config_path.parent.mkdir(parents=True, exist_ok=True)
            config_path.write_text(dnscrypt_config)
            
            # Запуск DNSCrypt
            self.dnscrypt_process = subprocess.Popen(
                ['dnscrypt-proxy', '-config', str(config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            # Настройка resolv.conf на использование DNSCrypt
            resolv_content = "nameserver 127.0.0.1\n"
            Path('/etc/resolv.conf').write_text(resolv_content)
            
            logger.info("DNSCrypt настроен и запущен")
            
        except Exception as e:
            logger.error(f"Ошибка настройки DNSCrypt: {e}")
            raise
    
    def _setup_doh(self):
        """Настройка DNS over HTTPS"""
        # TODO: Реализовать DoH через cloudflared или другой прокси
        pass
    
    def _setup_dot(self):
        """Настройка DNS over TLS"""
        # TODO: Реализовать DoT через stubby или systemd-resolved
        pass
    
    def _setup_standard_dns(self):
        """Настройка стандартных защищенных DNS серверов"""
        dns_servers = [s['ip'] for s in self.config['dns_servers']]
        resolv_content = "\n".join([f"nameserver {dns}" for dns in dns_servers])
        Path('/etc/resolv.conf').write_text(resolv_content)
    
    def _backup_resolv_conf(self):
        """Сохранение оригинального resolv.conf"""
        original = Path('/etc/resolv.conf')
        if original.exists():
            self.original_resolv = original.read_text()
            backup = Path('/tmp/anonshield_resolv.conf.backup')
            backup.write_text(self.original_resolv)
    
    def _restore_resolv_conf(self):
        """Восстановление оригинального resolv.conf"""
        if self.original_resolv:
            Path('/etc/resolv.conf').write_text(self.original_resolv)
        else:
            backup = Path('/tmp/anonshield_resolv.conf.backup')
            if backup.exists():
                Path('/etc/resolv.conf').write_text(backup.read_text())
    
    def _protect_resolv_conf(self):
        """Защита resolv.conf от изменений"""
        try:
            # Делаем файл неизменяемым
            subprocess.run(['chattr', '+i', '/etc/resolv.conf'], capture_output=True)
        except:
            pass
    
    def test_dns_leak(self) -> Dict[str, Any]:
        """Тест на DNS утечки"""
        results = {
            'leaked': False,
            'dns_servers': [],
            'location': None
        }
        
        try:
            # Проверка через dig
            test_domains = [
                'whoami.akamai.net',
                'resolver.dnscrypt.org',
                'dns-leak-test.org'
            ]
            
            for domain in test_domains:
                result = subprocess.run(
                    ['dig', '+short', domain],
                    capture_output=True,
                    text=True
                )
                
                if result.stdout:
                    # Анализ результатов
                    pass
            
            # Получение используемых DNS серверов
            result = subprocess.run(['cat', '/etc/resolv.conf'], 
                                  capture_output=True, text=True)
            
            for line in result.stdout.splitlines():
                if line.startswith('nameserver'):
                    dns = line.split()[1]
                    results['dns_servers'].append(dns)
            
            # Проверка на утечки
            if any(dns not in ['127.0.0.1', '::1'] and 
                  dns not in [s['ip'] for s in self.config['dns_servers']]
                  for dns in results['dns_servers']):
                results['leaked'] = True
            
        except Exception as e:
            logger.error(f"Ошибка теста DNS утечек: {e}")
        
        return results


# Главный класс управления файрволом
class FirewallManager:
    """Главный менеджер файрвола и сетевой безопасности"""
    
    def __init__(self):
        self.killswitch = KillSwitch()
        self.network_monitor = NetworkMonitor()
        self.dns_protection = DNSProtection()
        self.active = False
        
        # Конфигурация
        self.config = {
            'auto_killswitch': True,
            'monitor_network': True,
            'protect_dns': True,
            'log_blocked': True,
            'emergency_shutdown_key': 'Ctrl+Alt+F12'
        }
    
    def activate(self, vpn_interfaces: List[str] = None) -> bool:
        """Активация полной защиты"""
        try:
            logger.info("Активация защиты файрвола...")
            
            # Включение KillSwitch
            if self.config['auto_killswitch']:
                if not self.killswitch.enable(vpn_interfaces):
                    logger.error("Не удалось включить KillSwitch")
                    return False
            
            # Включение защиты DNS
            if self.config['protect_dns']:
                if not self.dns_protection.enable():
                    logger.warning("Не удалось включить защиту DNS")
            
            # Запуск мониторинга
            if self.config['monitor_network']:
                self.network_monitor.start_monitoring()
            
            self.active = True
            logger.info("Защита файрвола активирована")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка активации защиты: {e}")
            return False
    
    def deactivate(self) -> bool:
        """Деактивация защиты"""
        try:
            logger.info("Деактивация защиты файрвола...")
            
            # Отключение KillSwitch
            self.killswitch.disable()
            
            # Отключение защиты DNS
            self.dns_protection.disable()
            
            # Остановка мониторинга
            self.network_monitor.stop_monitoring()
            
            self.active = False
            logger.info("Защита файрвола деактивирована")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка деактивации защиты: {e}")
            return False
    
    def get_full_status(self) -> Dict[str, Any]:
        """Получение полного статуса защиты"""
        return {
            'active': self.active,
            'killswitch': self.killswitch.get_status(),
            'dns_protection': {
                'enabled': self.dns_protection.enabled,
                'servers': self.dns_protection.dns_servers
            },
            'monitoring': self.network_monitor.get_statistics(),
            'config': self.config
        }
    
    def emergency_shutdown(self):
        """Экстренное отключение всего"""
        logger.critical("ЭКСТРЕННОЕ ОТКЛЮЧЕНИЕ!")
        
        # Немедленная блокировка всего трафика
        subprocess.run(['iptables', '-P', 'INPUT', 'DROP'], capture_output=True)
        subprocess.run(['iptables', '-P', 'OUTPUT', 'DROP'], capture_output=True)
        subprocess.run(['iptables', '-P', 'FORWARD', 'DROP'], capture_output=True)
        subprocess.run(['iptables', '-F'], capture_output=True)
        
        # Отключение всех сетевых интерфейсов кроме lo
        interfaces = subprocess.run(['ip', 'link', 'show'], 
                                  capture_output=True, text=True)
        
        for line in interfaces.stdout.splitlines():
            if ':' in line:
                parts = line.split(':')
                if len(parts) >= 2:
                    iface = parts[1].strip()
                    if iface != 'lo':
                        subprocess.run(['ip', 'link', 'set', iface, 'down'],
                                     capture_output=True)
        
        logger.critical("Весь сетевой трафик заблокирован!")


# Тестирование
def test_firewall():
    """Тестирование функций файрвола"""
    manager = FirewallManager()
    
    # Активация защиты
    if manager.activate(['tun0']):
        print("Защита активирована")
        
        # Получение статуса
        status = manager.get_full_status()
        print(f"Статус: {json.dumps(status, indent=2, default=str)}")
        
        # Пауза
        time.sleep(5)
        
        # Деактивация
        manager.deactivate()
        print("Защита деактивирована")


if __name__ == "__main__":
    test_firewall()
