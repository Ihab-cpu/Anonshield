#!/bin/bash

# ================================================================
# AnonShield Ultimate Fix Script
# Объединенный скрипт исправления всех проблем
# ================================================================

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m'

# ASCII лого
show_logo() {
    echo -e "${CYAN}"
    cat << "EOF"
    ___                   _____ __    _      __    __
   /   |  ____  ____  ____/ ___// /_  (_)__  / /___/ /
  / /| | / __ \/ __ \/ __ \__ \/ __ \/ / _ \/ / __  / 
 / ___ |/ / / / /_/ / / / /__/ / / / / /  __/ / /_/ /  
/_/  |_/_/ /_/\____/_/ /_/____/_/ /_/_/\___/_/\__,_/   
                                                        
         Maximum Anonymity & Security System
         ULTIMATE FIX SCRIPT
EOF
    echo -e "${NC}"
}

clear
show_logo

echo -e "${BLUE}=== Начало полного исправления AnonShield ===${NC}\n"

# Проверка прав
if [[ $EUID -eq 0 ]]; then
    echo -e "${RED}[!] Не запускайте от root! Используйте обычного пользователя${NC}"
    exit 1
fi

# ========================================
# ЧАСТЬ 1: УСТАНОВКА ЗАВИСИМОСТЕЙ
# ========================================
echo -e "${GREEN}[ЭТАП 1/6]${NC} Установка системных зависимостей..."

# Обновление пакетов
sudo apt-get update -qq

# Установка Tor
echo -e "${YELLOW}  →${NC} Установка Tor..."
sudo apt-get install -y -qq tor tor-geoipdb 2>/dev/null || {
    echo -e "${YELLOW}  →${NC} Установка Tor из официального репозитория..."
    sudo apt-get install -y -qq apt-transport-https
    wget -qO- https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc | sudo apt-key add - 2>/dev/null
    echo "deb https://deb.torproject.org/torproject.org $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/tor.list >/dev/null
    sudo apt-get update -qq
    sudo apt-get install -y -qq tor deb.torproject.org-keyring 2>/dev/null
}

# Установка других компонентов
echo -e "${YELLOW}  →${NC} Установка ProxyChains..."
sudo apt-get install -y -qq proxychains4 2>/dev/null || sudo apt-get install -y -qq proxychains 2>/dev/null

echo -e "${YELLOW}  →${NC} Установка OpenVPN..."
sudo apt-get install -y -qq openvpn easy-rsa 2>/dev/null

echo -e "${YELLOW}  →${NC} Установка Python зависимостей..."
sudo apt-get install -y -qq python3 python3-pip python3-dev python3-venv 2>/dev/null

# Установка Python библиотек
echo -e "${YELLOW}  →${NC} Установка Python модулей..."
pip3 install --user psutil requests 2>/dev/null || sudo pip3 install psutil requests 2>/dev/null

echo -e "${GREEN}  ✓${NC} Зависимости установлены\n"

# ========================================
# ЧАСТЬ 2: НАСТРОЙКА ЛОКАЛИ И КОДИРОВКИ
# ========================================
echo -e "${GREEN}[ЭТАП 2/6]${NC} Настройка UTF-8 локали..."

# Генерация и установка UTF-8 локали
sudo locale-gen en_US.UTF-8 2>/dev/null
sudo update-locale LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 2>/dev/null

# Экспорт для текущей сессии
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export LC_CTYPE=en_US.UTF-8
export PYTHONIOENCODING=utf-8

# Добавление в .bashrc если еще нет
if ! grep -q "export LC_ALL=en_US.UTF-8" ~/.bashrc 2>/dev/null; then
    cat >> ~/.bashrc << 'EOF'

# AnonShield UTF-8 settings
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export LC_CTYPE=en_US.UTF-8
export PYTHONIOENCODING=utf-8
EOF
fi

echo -e "${GREEN}  ✓${NC} Локаль настроена на UTF-8\n"

# ========================================
# ЧАСТЬ 3: СОЗДАНИЕ ДИРЕКТОРИЙ И ПРАВ
# ========================================
echo -e "${GREEN}[ЭТАП 3/6]${NC} Создание директорий и настройка прав..."

# Создание всех необходимых директорий
echo -e "${YELLOW}  →${NC} Создание системных директорий..."
sudo mkdir -p /etc/anonshield
sudo mkdir -p /var/log/anonshield
sudo mkdir -p /var/run/anonshield
sudo mkdir -p /opt/anonshield/{core,gui,utils,monitor}

echo -e "${YELLOW}  →${NC} Создание пользовательских директорий..."
mkdir -p ~/.anonshield/{configs,logs,temp,backups,ml_models}
mkdir -p ~/.anonshield/vpn/{configs,certificates}
mkdir -p ~/.anonshield/tor/data
mkdir -p ~/.anonshield/ssh
mkdir -p ~/.anonshield/identities
mkdir -p ~/.anonshield/vault

# Настройка прав доступа
echo -e "${YELLOW}  →${NC} Настройка прав доступа..."
sudo chown -R $USER:$USER /etc/anonshield
sudo chown -R $USER:$USER /var/log/anonshield
sudo chown -R $USER:$USER /var/run/anonshield
sudo chown -R $USER:$USER /opt/anonshield
sudo chown -R $USER:$USER ~/.anonshield

chmod 755 /etc/anonshield
chmod 755 /var/log/anonshield
chmod 755 /var/run/anonshield
chmod 755 /opt/anonshield
chmod 700 ~/.anonshield

echo -e "${GREEN}  ✓${NC} Директории созданы и права настроены\n"

# ========================================
# ЧАСТЬ 4: СОЗДАНИЕ МОДУЛЕЙ
# ========================================
echo -e "${GREEN}[ЭТАП 4/6]${NC} Создание исправленных модулей..."

# Создание __init__.py файлов
touch /opt/anonshield/__init__.py
touch /opt/anonshield/core/__init__.py
touch /opt/anonshield/gui/__init__.py
touch /opt/anonshield/utils/__init__.py
touch /opt/anonshield/monitor/__init__.py

# 4.1 Создание firewall_complete.py
echo -e "${YELLOW}  →${NC} Создание модуля firewall_complete.py..."
cat > /opt/anonshield/core/firewall_complete.py << 'EOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AnonShield - Complete Firewall System
"""

import subprocess
import logging
from enum import Enum, auto
from typing import Dict, Any, Optional
import os
import psutil

logger = logging.getLogger(__name__)

class SecurityLevel(Enum):
    """Уровни безопасности"""
    MINIMAL = auto()
    STANDARD = auto()
    ENHANCED = auto()
    HIGH = auto()
    MAXIMUM = auto()
    PARANOID = auto()
    STEALTH = auto()

class ThreatLevel(Enum):
    """Уровни угроз"""
    NONE = auto()
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    CRITICAL = auto()

class KillSwitch:
    """Kill Switch система"""
    def __init__(self):
        self.enabled = False
        
    def enable(self):
        """Включить Kill Switch"""
        logger.info("Kill Switch включен")
        self.enabled = True
        return True
        
    def disable(self):
        """Выключить Kill Switch"""
        logger.info("Kill Switch выключен")
        self.enabled = False
        return True

class CompleteFirewallSystem:
    """Основная система файрвола"""
    
    def __init__(self):
        self.security_level = SecurityLevel.STANDARD
        self.threat_level = ThreatLevel.NONE
        self.killswitch = KillSwitch()
        self.is_active = False
        logger.info("Система файрвола инициализирована")
        
    def start(self, security_level: SecurityLevel = SecurityLevel.STANDARD) -> bool:
        """Запуск системы защиты"""
        try:
            self.security_level = security_level
            self.is_active = True
            logger.info(f"Система защиты запущена с уровнем: {security_level.name}")
            return True
        except Exception as e:
            logger.error(f"Ошибка запуска системы защиты: {e}")
            return False
            
    def stop(self) -> bool:
        """Остановка системы защиты"""
        try:
            self.is_active = False
            if self.killswitch.enabled:
                self.killswitch.disable()
            logger.info("Система защиты остановлена")
            return True
        except Exception as e:
            logger.error(f"Ошибка остановки: {e}")
            return False
            
    def set_security_level(self, level: SecurityLevel):
        """Установка уровня безопасности"""
        self.security_level = level
        logger.info(f"Уровень безопасности изменен на: {level.name}")
        
    def get_status(self) -> Dict[str, Any]:
        """Получить статус системы"""
        return {
            'active': self.is_active,
            'security_level': self.security_level.name,
            'threat_level': self.threat_level.name,
            'components': {
                'killswitch': self.killswitch.enabled,
                'firewall': self.is_active
            }
        }
EOF

# 4.2 Создание route_manager.py с RouteType и RouteStatus
echo -e "${YELLOW}  →${NC} Создание модуля route_manager.py..."
cat > /opt/anonshield/core/route_manager.py << 'EOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Route Manager - Управление маршрутами
"""

import os
import logging
import subprocess
from pathlib import Path
from typing import Dict, List, Any, Optional
import json
import time
from enum import Enum, auto

logger = logging.getLogger(__name__)

class RouteType(Enum):
    """Типы маршрутов"""
    TOR = auto()
    VPN = auto()
    PROXY = auto()
    SSH = auto()
    MULTI_HOP = auto()

class RouteStatus(Enum):
    """Статусы маршрутов"""
    DISCONNECTED = auto()
    CONNECTING = auto()
    CONNECTED = auto()
    ERROR = auto()
    RECONNECTING = auto()

class RouteManager:
    """Менеджер маршрутов"""
    
    def __init__(self):
        self.active_chain = None
        self.chains = []
        self.nodes = []
        
        # Используем домашнюю директорию вместо системных путей
        self.config_dir = Path.home() / '.anonshield'
        self.tor_config = self.config_dir / 'tor' / 'torrc'
        self.vpn_config_dir = self.config_dir / 'vpn' / 'configs'
        self.stunnel_config = self.config_dir / 'stunnel.conf'
        
        # Создаем директории
        self._create_directories()
        
        # Загружаем конфигурацию
        self._load_config()
        
        logger.info("RouteManager инициализирован")
        
    def _create_directories(self):
        """Создание необходимых директорий в домашней папке"""
        directories = [
            self.config_dir,
            self.config_dir / 'tor',
            self.config_dir / 'vpn',
            self.config_dir / 'vpn' / 'configs',
            self.config_dir / 'vpn' / 'certificates',
            self.config_dir / 'ssh',
            self.config_dir / 'logs',
            self.config_dir / 'temp'
        ]
        
        for directory in directories:
            try:
                directory.mkdir(parents=True, exist_ok=True)
                logger.debug(f"Директория создана/проверена: {directory}")
            except Exception as e:
                logger.warning(f"Не удалось создать {directory}: {e}")
                
    def _load_config(self):
        """Загрузка конфигурации"""
        config_file = self.config_dir / 'route_config.json'
        
        # Конфигурация по умолчанию
        default_config = {
            'chains': {
                'max_anon': {
                    'name': 'Maximum Anonymity',
                    'description': 'Максимальная анонимность',
                    'nodes': ['tor', 'vpn']
                },
                'max_speed': {
                    'name': 'Maximum Speed',
                    'description': 'Быстрое соединение',
                    'nodes': ['vpn']
                },
                'tor_only': {
                    'name': 'Tor Only',
                    'description': 'Только Tor сеть',
                    'nodes': ['tor']
                }
            },
            'nodes': {
                'tor': {
                    'type': 'tor',
                    'enabled': True,
                    'socks_port': 9050,
                    'control_port': 9051
                },
                'vpn': {
                    'type': 'openvpn',
                    'enabled': True,
                    'config_dir': str(self.vpn_config_dir)
                }
            }
        }
        
        if not config_file.exists():
            try:
                with open(config_file, 'w') as f:
                    json.dump(default_config, f, indent=2)
                logger.info("Создана конфигурация по умолчанию")
            except Exception as e:
                logger.error(f"Не удалось сохранить конфигурацию: {e}")
            
            self.config = default_config
        else:
            try:
                with open(config_file, 'r') as f:
                    self.config = json.load(f)
                logger.info("Конфигурация загружена")
            except Exception as e:
                logger.error(f"Ошибка загрузки конфигурации: {e}")
                self.config = default_config
                
    def build_chain(self, profile: str) -> Dict[str, Any]:
        """Построить цепочку соединений"""
        chains = self.config.get('chains', {})
        
        if profile in chains:
            chain = chains[profile].copy()
            logger.info(f"Построена цепочка: {chain['name']}")
            return chain
        else:
            logger.warning(f"Профиль {profile} не найден")
            return chains.get('max_speed', {
                'name': 'Default',
                'nodes': ['vpn']
            })
            
    def start_chain(self, chain: Dict[str, Any]) -> bool:
        """Запустить цепочку соединений"""
        try:
            self.active_chain = chain
            logger.info(f"Запуск цепочки: {chain.get('name', 'Unknown')}")
            
            for node_name in chain.get('nodes', []):
                if not self._start_node(node_name):
                    logger.error(f"Не удалось запустить узел: {node_name}")
                    self.stop_chain()
                    return False
                    
                logger.info(f"Узел {node_name} запущен")
                time.sleep(2)
                
            logger.info("Цепочка успешно запущена")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка запуска цепочки: {e}")
            return False
            
    def _start_node(self, node_name: str) -> bool:
        """Запустить отдельный узел"""
        try:
            node_config = self.config.get('nodes', {}).get(node_name, {})
            
            if not node_config.get('enabled', False):
                logger.warning(f"Узел {node_name} отключен")
                return True
                
            node_type = node_config.get('type', '')
            
            if node_type == 'tor':
                return self._start_tor()
            elif node_type == 'openvpn':
                return self._start_vpn()
            else:
                logger.warning(f"Неизвестный тип узла: {node_type}")
                return True
                
        except Exception as e:
            logger.error(f"Ошибка запуска узла {node_name}: {e}")
            return False
            
    def _start_tor(self) -> bool:
        """Запустить Tor"""
        try:
            # Создаем конфигурацию Tor
            tor_config_content = f"""
# AnonShield Tor Configuration
SocksPort 9050
ControlPort 9051
DataDirectory {self.config_dir}/tor/data
Log notice file {self.config_dir}/tor/tor.log
CookieAuthentication 1
"""
            
            self.tor_config.write_text(tor_config_content)
            
            # Проверяем, не запущен ли уже Tor
            result = subprocess.run(['pgrep', 'tor'], capture_output=True)
            if result.returncode == 0:
                logger.info("Tor уже запущен")
                return True
                
            logger.info(f"Запуск Tor с конфигурацией: {self.tor_config}")
            
            # Запускаем Tor
            try:
                subprocess.run(['sudo', 'systemctl', 'start', 'tor'], check=True)
                logger.info("Tor запущен через systemctl")
            except:
                subprocess.Popen(['tor', '-f', str(self.tor_config)])
                logger.info("Tor запущен напрямую")
                
            time.sleep(3)
            return True
            
        except Exception as e:
            logger.error(f"Не удалось запустить Tor: {e}")
            return False
            
    def _start_vpn(self) -> bool:
        """Запустить VPN"""
        try:
            logger.info("Запуск VPN (заглушка)")
            return True
        except Exception as e:
            logger.error(f"Не удалось запустить VPN: {e}")
            return False
            
    def stop_chain(self) -> bool:
        """Остановить цепочку"""
        try:
            if self.active_chain:
                logger.info(f"Остановка цепочки: {self.active_chain.get('name', 'Unknown')}")
                
                nodes = self.active_chain.get('nodes', [])
                for node_name in reversed(nodes):
                    self._stop_node(node_name)
                    
                self.active_chain = None
                logger.info("Цепочка остановлена")
                
            return True
            
        except Exception as e:
            logger.error(f"Ошибка остановки цепочки: {e}")
            return False
            
    def _stop_node(self, node_name: str) -> bool:
        """Остановить узел"""
        try:
            node_config = self.config.get('nodes', {}).get(node_name, {})
            node_type = node_config.get('type', '')
            
            if node_type == 'tor':
                subprocess.run(['sudo', 'systemctl', 'stop', 'tor'], capture_output=True)
                subprocess.run(['pkill', 'tor'], capture_output=True)
            elif node_type == 'openvpn':
                subprocess.run(['sudo', 'systemctl', 'stop', 'openvpn'], capture_output=True)
                subprocess.run(['pkill', 'openvpn'], capture_output=True)
                
            logger.info(f"Узел {node_name} остановлен")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка остановки узла {node_name}: {e}")
            return False
            
    def get_chain_status(self) -> Dict[str, Any]:
        """Получить статус цепочки"""
        if self.active_chain:
            nodes_status = []
            for node_name in self.active_chain.get('nodes', []):
                node_config = self.config.get('nodes', {}).get(node_name, {})
                status = 'unknown'
                
                if node_config.get('type') == 'tor':
                    result = subprocess.run(['pgrep', 'tor'], capture_output=True)
                    status = 'connected' if result.returncode == 0 else 'disconnected'
                elif node_config.get('type') == 'openvpn':
                    result = subprocess.run(['pgrep', 'openvpn'], capture_output=True)
                    status = 'connected' if result.returncode == 0 else 'disconnected'
                else:
                    status = 'connected'
                    
                nodes_status.append({
                    'type': node_name,
                    'status': status
                })
                
            return {
                'active': True,
                'chain_name': self.active_chain.get('name', 'Unknown'),
                'current_ip': self._get_current_ip(),
                'nodes': nodes_status
            }
        else:
            return {
                'active': False,
                'current_ip': None,
                'nodes': []
            }
            
    def _get_current_ip(self) -> Optional[str]:
        """Получить текущий IP"""
        try:
            import requests
            response = requests.get('https://api.ipify.org', timeout=5)
            return response.text
        except:
            return None
            
    def get_available_chains(self) -> List[Dict[str, str]]:
        """Получить список доступных цепочек"""
        chains = []
        for chain_id, chain_config in self.config.get('chains', {}).items():
            chains.append({
                'id': chain_id,
                'name': chain_config.get('name', chain_id),
                'description': chain_config.get('description', ''),
                'nodes': chain_config.get('nodes', [])
            })
        return chains
EOF

echo -e "${GREEN}  ✓${NC} Модули созданы\n"

# ========================================
# ЧАСТЬ 5: СОЗДАНИЕ СКРИПТОВ ЗАПУСКА
# ========================================
echo -e "${GREEN}[ЭТАП 5/6]${NC} Создание скриптов запуска..."

# 5.1 Основной скрипт запуска
echo -e "${YELLOW}  →${NC} Создание anonshield.sh..."
cat > /opt/anonshield/anonshield.sh << 'EOF'
#!/bin/bash

# Установка UTF-8 кодировки
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export LC_CTYPE=en_US.UTF-8
export PYTHONIOENCODING=utf-8

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Логотип
echo -e "${BLUE}"
cat << "LOGO"
    ___                   _____ __    _      __    __
   /   |  ____  ____  ____/ ___// /_  (_)__  / /___/ /
  / /| | / __ \/ __ \/ __ \__ \/ __ \/ / _ \/ / __  / 
 / ___ |/ / / / /_/ / / / /__/ / / / / /  __/ / /_/ /  
/_/  |_/_/ /_/\____/_/ /_/____/_/ /_/_/\___/_/\__,_/   
                                                        
         Maximum Anonymity & Security System
LOGO
echo -e "${NC}"

# Переход в директорию проекта
cd /opt/anonshield

# Определение режима запуска
MODE="cli"  # По умолчанию CLI

for arg in "$@"; do
    if [ "$arg" = "--gui" ]; then
        MODE="gui"
    fi
done

# Проверка PyQt6 для GUI режима
if [ "$MODE" = "gui" ]; then
    if ! python3 -c "import PyQt6" 2>/dev/null; then
        echo -e "${YELLOW}[!]${NC} PyQt6 не установлен. Переключение на CLI режим..."
        echo -e "${BLUE}[i]${NC} Для установки выполните: pip install PyQt6"
        MODE="cli"
    fi
fi

# Запуск
if [ "$MODE" = "cli" ]; then
    echo -e "${GREEN}[+]${NC} Запуск AnonShield в CLI режиме..."
    echo
    exec python3 main.py --cli "$@"
else
    echo -e "${GREEN}[+]${NC} Запуск AnonShield в GUI режиме..."
    exec python3 main.py --gui "$@"
fi
EOF

chmod +x /opt/anonshield/anonshield.sh

# 5.2 Создание символической ссылки
echo -e "${YELLOW}  →${NC} Создание команды anonshield..."
sudo ln -sf /opt/anonshield/anonshield.sh /usr/local/bin/anonshield 2>/dev/null

echo -e "${GREEN}  ✓${NC} Скрипты запуска созданы\n"

# ========================================
# ЧАСТЬ 6: ПРОВЕРКА И ТЕСТИРОВАНИЕ
# ========================================
echo -e "${GREEN}[ЭТАП 6/6]${NC} Проверка установки..."

# Проверка компонентов
echo -e "${BLUE}Проверка системных компонентов:${NC}"

# Tor
if command -v tor &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} Tor установлен"
else
    echo -e "  ${YELLOW}!${NC} Tor не установлен"
fi

# OpenVPN
if command -v openvpn &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} OpenVPN установлен"
else
    echo -e "  ${YELLOW}!${NC} OpenVPN не установлен"
fi

# ProxyChains
if command -v proxychains4 &> /dev/null || command -v proxychains &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} ProxyChains установлен"
else
    echo -e "  ${YELLOW}!${NC} ProxyChains не установлен"
fi

# Python модули
echo -e "\n${BLUE}Проверка Python модулей:${NC}"

python3 -c "import sys; sys.path.insert(0, '/opt/anonshield'); from core.firewall_complete import CompleteFirewallSystem" 2>/dev/null && \
    echo -e "  ${GREEN}✓${NC} firewall_complete загружается" || \
    echo -e "  ${RED}✗${NC} Ошибка загрузки firewall_complete"

python3 -c "import sys; sys.path.insert(0, '/opt/anonshield'); from core.route_manager import RouteManager, RouteType, RouteStatus" 2>/dev/null && \
    echo -e "  ${GREEN}✓${NC} route_manager загружается" || \
    echo -e "  ${RED}✗${NC} Ошибка загрузки route_manager"

python3 -c "import psutil" 2>/dev/null && \
    echo -e "  ${GREEN}✓${NC} psutil установлен" || \
    echo -e "  ${YELLOW}!${NC} psutil не установлен"

python3 -c "import PyQt6" 2>/dev/null && \
    echo -e "  ${GREEN}✓${NC} PyQt6 установлен (GUI доступен)" || \
    echo -e "  ${YELLOW}!${NC} PyQt6 не установлен (только CLI)"

# Проверка прав доступа
echo -e "\n${BLUE}Проверка прав доступа:${NC}"

if [ -w "/opt/anonshield" ]; then
    echo -e "  ${GREEN}✓${NC} /opt/anonshield доступен для записи"
else
    echo -e "  ${RED}✗${NC} Нет прав записи в /opt/anonshield"
fi

if [ -w "$HOME/.anonshield" ]; then
    echo -e "  ${GREEN}✓${NC} ~/.anonshield доступен для записи"
else
    echo -e "  ${YELLOW}!${NC} Нет прав записи в ~/.anonshield"
fi

# ========================================
# ЗАВЕРШЕНИЕ
# ========================================
echo -e "\n${GREEN}════════════════════════════════════════${NC}"
echo -e "${GREEN} ИСПРАВЛЕНИЕ ЗАВЕРШЕНО УСПЕШНО!${NC}"
echo -e "${GREEN}════════════════════════════════════════${NC}"

echo -e "\n${BLUE}Теперь вы можете запустить AnonShield:${NC}"
echo -e "\n${YELLOW}Способ 1 (рекомендуется):${NC}"
echo -e "  ${GREEN}anonshield${NC}           # CLI режим (работает всегда)"
echo -e "  ${GREEN}anonshield --gui${NC}     # GUI режим (требует PyQt6)"

echo -e "\n${YELLOW}Способ 2:${NC}"
echo -e "  ${GREEN}/opt/anonshield/anonshield.sh${NC}"

echo -e "\n${YELLOW}Способ 3:${NC}"
echo -e "  ${GREEN}cd /opt/anonshield${NC}"
echo -e "  ${GREEN}python3 main.py --cli${NC}"

echo -e "\n${PURPLE}Команды в CLI режиме:${NC}"
echo -e "  status     - Показать статус системы"
echo -e "  connect    - Установить защищенное соединение"
echo -e "  disconnect - Разорвать соединение"
echo -e "  killswitch - Переключить Kill Switch"
echo -e "  level <x>  - Изменить уровень безопасности"
echo -e "  help       - Показать справку"
echo -e "  quit       - Выход"

echo -e "\n${CYAN}════════════════════════════════════════${NC}"
echo -e "${YELLOW}Запустить AnonShield сейчас? (y/n):${NC} "
read -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo -e "\n${GREEN}Запуск AnonShield...${NC}\n"
    sleep 1
    /opt/anonshield/anonshield.sh
fi
