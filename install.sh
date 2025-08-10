#!/bin/bash

# ================================================================
# AnonShield Installation Script for Ubuntu (Fixed Version)
# Исправленная версия для совместимости с разными версиями Ubuntu
# ================================================================

set -e  # Остановка при ошибке

# Цвета для вывода
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m' # No Color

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
EOF
    echo -e "${NC}"
}

# Функция для вывода сообщений
print_msg() {
    echo -e "${GREEN}[+]${NC} $1"
}

print_error() {
    echo -e "${RED}[!]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[*]${NC} $1"
}

print_info() {
    echo -e "${BLUE}[i]${NC} $1"
}

# Проверка версии Ubuntu
check_ubuntu_version() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        VERSION_ID="${VERSION_ID}"
        print_info "Обнаружена Ubuntu ${VERSION_ID}"
        
        # Преобразуем версию в число для сравнения
        VERSION_NUM=$(echo "${VERSION_ID}" | sed 's/\.//')
        
        if [[ $VERSION_NUM -ge 2304 ]]; then
            USE_BREAK_SYSTEM_PACKAGES="--break-system-packages"
            print_info "Используется новый pip с --break-system-packages"
        else
            USE_BREAK_SYSTEM_PACKAGES=""
            print_info "Используется стандартный pip"
        fi
    else
        USE_BREAK_SYSTEM_PACKAGES=""
    fi
}

# Установка Python библиотек с правильными опциями
install_python_libraries() {
    print_msg "Установка Python библиотек..."
    
    # Проверяем версию Ubuntu для определения нужных опций pip
    check_ubuntu_version
    
    # Обновление pip
    print_info "Обновление pip..."
    if [[ -n "$USE_BREAK_SYSTEM_PACKAGES" ]]; then
        python3 -m pip install --upgrade pip setuptools wheel $USE_BREAK_SYSTEM_PACKAGES || \
        python3 -m pip install --user --upgrade pip setuptools wheel
    else
        # Для старых версий используем --user или виртуальное окружение
        python3 -m pip install --user --upgrade pip setuptools wheel || \
        sudo python3 -m pip install --upgrade pip setuptools wheel
    fi
    
    # Основные библиотеки
    PYTHON_PACKAGES=(
        # GUI
        "PyQt6"
        "PyQt6-WebEngine"
        "pyqtgraph"
        
        # Сеть и безопасность
        "scapy"
        "python-nmap"
        "requests"
        "urllib3"
        "pysocks"
        "stem"
        "python-iptables"
        
        # Криптография
        "cryptography"
        "pycryptodome"
        "pyOpenSSL"
        
        # Системные
        "psutil"
        "netifaces"
        "pyroute2"
        
        # ML и анализ
        "numpy"
        "pandas"
        "scikit-learn"
        "joblib"
        
        # Утилиты
        "pyyaml"
        "python-dotenv"
        "colorama"
        "tqdm"
        "faker"
        
        # Веб и карты
        "folium"
        "geopy"
        
        # Дополнительные
        "dpkt"
    )
    
    # Установка пакетов с правильными опциями
    for package in "${PYTHON_PACKAGES[@]}"; do
        print_info "Установка $package..."
        
        if [[ -n "$USE_BREAK_SYSTEM_PACKAGES" ]]; then
            # Новая версия Ubuntu (23.04+)
            python3 -m pip install "$package" $USE_BREAK_SYSTEM_PACKAGES || \
            python3 -m pip install --user "$package" || \
            print_warning "Не удалось установить $package"
        else
            # Старая версия Ubuntu
            # Пробуем разные методы установки
            python3 -m pip install --user "$package" || \
            sudo python3 -m pip install "$package" || \
            sudo -H python3 -m pip install "$package" || \
            print_warning "Не удалось установить $package"
        fi
    done
    
    print_msg "Установка Python библиотек завершена"
}

# Альтернативный метод установки через apt где возможно
install_python_libraries_apt() {
    print_msg "Установка Python библиотек через apt..."
    
    APT_PACKAGES=(
        "python3-pyqt6"
        "python3-scapy"
        "python3-requests"
        "python3-cryptography"
        "python3-psutil"
        "python3-netifaces"
        "python3-numpy"
        "python3-pandas"
        "python3-sklearn"
        "python3-yaml"
        "python3-colorama"
        "python3-faker"
    )
    
    for package in "${APT_PACKAGES[@]}"; do
        sudo apt-get install -y -qq "$package" 2>/dev/null || print_warning "Пакет $package недоступен в apt"
    done
}

# Проверка root прав
check_root() {
    if [[ $EUID -eq 0 ]]; then
        print_error "Не запускайте этот скрипт от root!"
        print_info "Скрипт запросит sudo пароль когда потребуется"
        exit 1
    fi
}

# Проверка ОС
check_os() {
    if [[ ! -f /etc/os-release ]]; then
        print_error "Не удается определить ОС"
        exit 1
    fi
    
    . /etc/os-release
    if [[ "$ID" != "ubuntu" ]] && [[ "$ID_LIKE" != *"ubuntu"* ]]; then
        print_warning "Этот скрипт оптимизирован для Ubuntu"
        read -p "Продолжить установку? (y/n): " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    fi
}

# Запрос sudo пароля и сохранение сессии
setup_sudo() {
    print_info "Требуется пароль sudo для установки"
    sudo -v
    
    # Поддержание sudo сессии
    while true; do 
        sudo -n true
        sleep 60
        kill -0 "$$" || exit
    done 2>/dev/null &
}

# Создание структуры директорий
create_directories() {
    print_msg "Создание структуры директорий..."
    
    # Основные директории
    mkdir -p ~/.anonshield/{configs,logs,temp,backups,ml_models}
    mkdir -p ~/.anonshield/vpn/{configs,certificates}
    mkdir -p ~/.anonshield/tor
    mkdir -p ~/.anonshield/ssh
    mkdir -p ~/.anonshield/identities
    mkdir -p ~/.anonshield/vault
    
    # Системные директории (требуют sudo)
    sudo mkdir -p /etc/anonshield/{vpn,tor,ssh,certs,rules}
    sudo mkdir -p /var/log/anonshield
    sudo mkdir -p /var/lib/anonshield
    sudo mkdir -p /var/run/anonshield
    
    # Установка прав
    sudo chown -R $USER:$USER ~/.anonshield
    sudo chown -R $USER:$USER /var/log/anonshield
    sudo chmod 700 ~/.anonshield
}

# Обновление системы
update_system() {
    print_msg "Обновление системы..."
    sudo apt-get update -qq
    # Не делаем upgrade автоматически, так как это может занять много времени
    # sudo apt-get upgrade -y -qq
}

# Установка базовых зависимостей
install_base_dependencies() {
    print_msg "Установка базовых зависимостей..."
    
    BASE_PACKAGES=(
        # Основные утилиты
        curl wget git build-essential
        software-properties-common apt-transport-https
        ca-certificates gnupg lsb-release
        
        # Python и pip
        python3 python3-pip python3-dev python3-venv
        python3-setuptools python3-wheel
        
        # Сетевые инструменты
        net-tools iproute2 iptables
        iputils-ping traceroute nmap netcat
        dnsutils whois tcpdump
        
        # Безопасность
        openssl openssh-client gnupg2
        ufw fail2ban
        
        # Системные утилиты
        htop psmisc
        rsync screen tmux
        
        # Библиотеки разработки
        libssl-dev libffi-dev libpcap-dev
        libsqlite3-dev
        libbz2-dev libreadline-dev libncurses5-dev
        libgdbm-dev libnss3-dev libxml2-dev libxslt1-dev
        zlib1g-dev
    )
    
    for package in "${BASE_PACKAGES[@]}"; do
        print_info "Установка $package..."
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$package" 2>/dev/null || print_warning "Не удалось установить $package"
    done
}

# Установка Tor
install_tor() {
    print_msg "Установка Tor..."
    
    # Установка из стандартных репозиториев Ubuntu
    sudo apt-get install -y -qq tor obfs4proxy || print_warning "Не удалось установить Tor"
    
    # Настройка Tor
    sudo tee /etc/tor/torrc.anonshield > /dev/null << 'EOF'
# AnonShield Tor Configuration
SocksPort 9050
ControlPort 9051
CookieAuthentication 1

# Безопасность
SafeLogging 1
AvoidDiskWrites 1

# Производительность
NumEntryGuards 3
CircuitBuildTimeout 10
LearnCircuitBuildTimeout 0
EOF
    
    sudo systemctl stop tor 2>/dev/null || true
    sudo systemctl disable tor 2>/dev/null || true
}

# Установка остальных компонентов
install_network_tools() {
    print_msg "Установка сетевых инструментов..."
    
    # OpenVPN
    sudo apt-get install -y -qq openvpn network-manager-openvpn || print_warning "OpenVPN не установлен"
    
    # WireGuard
    sudo apt-get install -y -qq wireguard wireguard-tools || print_warning "WireGuard не установлен"
    
    # ProxyChains
    sudo apt-get install -y -qq proxychains4 || print_warning "ProxyChains не установлен"
    
    # DNSCrypt
    sudo apt-get install -y -qq dnscrypt-proxy || print_warning "DNSCrypt не установлен"
    
    # Shadowsocks
    sudo apt-get install -y -qq shadowsocks-libev || print_warning "Shadowsocks не установлен"
}

# Копирование файлов проекта
copy_project_files() {
    print_msg "Установка файлов проекта..."
    
    # Получение текущей директории (где находится скрипт)
    SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
    
    # Создание директории проекта
    PROJECT_DIR="/opt/anonshield"
    sudo mkdir -p "$PROJECT_DIR"
    
    # Копирование Python файлов
    print_info "Копирование основных модулей..."
    
    # Копируем все .py файлы
    for file in "$SCRIPT_DIR"/*.py; do
        if [ -f "$file" ]; then
            sudo cp "$file" "$PROJECT_DIR/" 2>/dev/null || true
        fi
    done
    
    # Создание структуры модулей
    sudo mkdir -p "$PROJECT_DIR"/{core,gui,utils,monitor}
    
    # Создание __init__.py файлов
    sudo touch "$PROJECT_DIR/__init__.py"
    sudo touch "$PROJECT_DIR/core/__init__.py"
    sudo touch "$PROJECT_DIR/gui/__init__.py"
    sudo touch "$PROJECT_DIR/utils/__init__.py"
    sudo touch "$PROJECT_DIR/monitor/__init__.py"
    
    # Распределение файлов по модулям (если они существуют)
    [ -f "$PROJECT_DIR/route_manager.py" ] && sudo mv "$PROJECT_DIR/route_manager.py" "$PROJECT_DIR/core/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/firewall_module.py" ] && sudo mv "$PROJECT_DIR/firewall_module.py" "$PROJECT_DIR/core/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/firewall_advanced.py" ] && sudo mv "$PROJECT_DIR/firewall_advanced.py" "$PROJECT_DIR/core/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/firewall_complete.py" ] && sudo mv "$PROJECT_DIR/firewall_complete.py" "$PROJECT_DIR/core/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/vpn_manager.py" ] && sudo mv "$PROJECT_DIR/vpn_manager.py" "$PROJECT_DIR/core/" 2>/dev/null || true
    
    [ -f "$PROJECT_DIR/gui_main_window.py" ] && sudo mv "$PROJECT_DIR/gui_main_window.py" "$PROJECT_DIR/gui/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/map_widget.py" ] && sudo mv "$PROJECT_DIR/map_widget.py" "$PROJECT_DIR/gui/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/charts.py" ] && sudo mv "$PROJECT_DIR/charts.py" "$PROJECT_DIR/gui/" 2>/dev/null || true
    
    [ -f "$PROJECT_DIR/ai_monitor.py" ] && sudo mv "$PROJECT_DIR/ai_monitor.py" "$PROJECT_DIR/monitor/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/network_analyzer.py" ] && sudo mv "$PROJECT_DIR/network_analyzer.py" "$PROJECT_DIR/monitor/" 2>/dev/null || true
    
    [ -f "$PROJECT_DIR/cleaner.py" ] && sudo mv "$PROJECT_DIR/cleaner.py" "$PROJECT_DIR/utils/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/vault.py" ] && sudo mv "$PROJECT_DIR/vault.py" "$PROJECT_DIR/utils/" 2>/dev/null || true
    [ -f "$PROJECT_DIR/identity_manager.py" ] && sudo mv "$PROJECT_DIR/identity_manager.py" "$PROJECT_DIR/utils/" 2>/dev/null || true
    
    # Копирование run.sh и main.py если они есть
    [ -f "$SCRIPT_DIR/run.sh" ] && sudo cp "$SCRIPT_DIR/run.sh" "$PROJECT_DIR/" 2>/dev/null || true
    [ -f "$SCRIPT_DIR/main.py" ] && sudo cp "$SCRIPT_DIR/main.py" "$PROJECT_DIR/" 2>/dev/null || true
    
    # Установка прав
    sudo chown -R $USER:$USER "$PROJECT_DIR"
    sudo chmod -R 755 "$PROJECT_DIR"
    [ -f "$PROJECT_DIR/run.sh" ] && sudo chmod +x "$PROJECT_DIR/run.sh"
}

# Создание файлов конфигурации
create_config_files() {
    print_msg "Создание файлов конфигурации..."
    
    # Основная конфигурация
    cat > ~/.anonshield/configs/main.yaml << 'EOF'
# AnonShield Main Configuration
version: 1.0

security:
  default_level: STANDARD
  auto_escalate: true

network:
  vpn_interfaces:
    - tun0
    - wg0

monitoring:
  ai_training_hours: 24
  integrity_check_interval: 3600
EOF
}

# Проверка установки
verify_installation() {
    print_msg "Проверка установки..."
    
    ERRORS=0
    
    # Проверка Python модулей
    python3 -c "import PyQt6" 2>/dev/null || { print_warning "PyQt6 не установлен (GUI может не работать)"; }
    python3 -c "import psutil" 2>/dev/null || { print_error "Psutil не установлен"; ((ERRORS++)); }
    
    # Проверка системных компонентов
    command -v tor >/dev/null 2>&1 || { print_warning "Tor не установлен"; }
    command -v openvpn >/dev/null 2>&1 || { print_warning "OpenVPN не установлен"; }
    
    # Проверка директорий
    [ -d "/opt/anonshield" ] || { print_error "Директория проекта не создана"; ((ERRORS++)); }
    [ -d "$HOME/.anonshield" ] || { print_error "Пользовательская директория не создана"; ((ERRORS++)); }
    
    if [ $ERRORS -eq 0 ]; then
        print_msg "Основные компоненты установлены!"
        return 0
    else
        print_warning "Некоторые компоненты могут отсутствовать"
        return 1
    fi
}

# Главная функция установки
main() {
    clear
    show_logo
    
    print_info "Начало установки AnonShield..."
    echo
    
    # Проверки
    check_root
    check_os
    setup_sudo
    
    # Основная установка
    create_directories
    update_system
    install_base_dependencies
    
    # Установка Python библиотек
    print_msg "Настройка Python окружения..."
    
    # Пробуем сначала через apt
    install_python_libraries_apt
    
    # Затем через pip
    install_python_libraries
    
    # Установка сетевых инструментов
    install_network_tools
    
    # Установка файлов проекта
    copy_project_files
    create_config_files
    
    # Проверка
    verify_installation
    
    echo
    print_msg "================================"
    print_msg "Установка завершена!"
    print_msg "================================"
    echo
    print_info "Файлы установлены в: /opt/anonshield/"
    print_info "Конфигурация в: ~/.anonshield/"
    echo
    print_warning "Для запуска используйте:"
    print_info "  cd /opt/anonshield"
    print_info "  python3 main.py"
    echo
    print_info "Или если есть run.sh:"
    print_info "  /opt/anonshield/run.sh"
    echo
}

# Запуск установки
main "$@"
