#!/bin/bash

# ================================================================
# AnonShield Run Script
# Скрипт запуска системы защиты
# ================================================================

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Директории
ANONSHIELD_DIR="/opt/anonshield"
CONFIG_DIR="$HOME/.anonshield"
LOG_FILE="/var/log/anonshield/anonshield.log"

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

# Проверка зависимостей
check_dependencies() {
    echo -e "${BLUE}[*]${NC} Проверка зависимостей..."
    
    MISSING_DEPS=()
    
    # Проверка Python
    if ! command -v python3 &> /dev/null; then
        MISSING_DEPS+=("python3")
    fi
    
    # Проверка PyQt6
    if ! python3 -c "import PyQt6" 2>/dev/null; then
        MISSING_DEPS+=("PyQt6")
    fi
    
    # Проверка основных компонентов
    for cmd in tor openvpn proxychains4; do
        if ! command -v $cmd &> /dev/null; then
            MISSING_DEPS+=("$cmd")
        fi
    done
    
    if [ ${#MISSING_DEPS[@]} -ne 0 ]; then
        echo -e "${RED}[!]${NC} Отсутствуют зависимости: ${MISSING_DEPS[*]}"
        echo -e "${YELLOW}[*]${NC} Запустите install.sh для установки"
        exit 1
    fi
    
    echo -e "${GREEN}[+]${NC} Все зависимости установлены"
}

# Проверка прав
check_permissions() {
    # Проверка существования директорий
    if [ ! -d "$ANONSHIELD_DIR" ]; then
        echo -e "${RED}[!]${NC} Директория $ANONSHIELD_DIR не найдена"
        echo -e "${YELLOW}[*]${NC} Запустите install.sh для установки"
        exit 1
    fi
    
    if [ ! -d "$CONFIG_DIR" ]; then
        echo -e "${YELLOW}[*]${NC} Создание директории конфигурации..."
        mkdir -p "$CONFIG_DIR"
    fi
    
    # Проверка прав на запись в лог
    if [ ! -w "/var/log/anonshield" ]; then
        echo -e "${YELLOW}[*]${NC} Настройка прав для логов..."
        sudo chown -R $USER:$USER /var/log/anonshield
    fi
}

# Запуск в GUI режиме
run_gui() {
    echo -e "${GREEN}[+]${NC} Запуск AnonShield в GUI режиме..."
    
    # Проверка X сервера
    if [ -z "$DISPLAY" ]; then
        echo -e "${RED}[!]${NC} X сервер не обнаружен"
        echo -e "${YELLOW}[*]${NC} Используйте --cli для запуска в консольном режиме"
        exit 1
    fi
    
    cd "$ANONSHIELD_DIR"
    python3 main.py --gui "$@" 2>&1 | tee -a "$LOG_FILE"
}

# Запуск в CLI режиме
run_cli() {
    echo -e "${GREEN}[+]${NC} Запуск AnonShield в CLI режиме..."
    
    cd "$ANONSHIELD_DIR"
    python3 main.py --cli "$@" 2>&1 | tee -a "$LOG_FILE"
}

# Запуск в режиме демона
run_daemon() {
    echo -e "${GREEN}[+]${NC} Запуск AnonShield в режиме демона..."
    
    # Проверка, не запущен ли уже
    if pgrep -f "anonshield.*--daemon" > /dev/null; then
        echo -e "${YELLOW}[*]${NC} AnonShield уже запущен в режиме демона"
        echo -e "${BLUE}[i]${NC} Используйте 'systemctl status anonshield' для проверки статуса"
        exit 0
    fi
    
    cd "$ANONSHIELD_DIR"
    nohup python3 main.py --daemon "$@" >> "$LOG_FILE" 2>&1 &
    
    echo -e "${GREEN}[+]${NC} Демон запущен с PID: $!"
    echo $! > /var/run/anonshield/anonshield.pid
}

# Остановка демона
stop_daemon() {
    echo -e "${YELLOW}[*]${NC} Остановка AnonShield демона..."
    
    if [ -f /var/run/anonshield/anonshield.pid ]; then
        PID=$(cat /var/run/anonshield/anonshield.pid)
        if kill -0 $PID 2>/dev/null; then
            kill $PID
            echo -e "${GREEN}[+]${NC} Демон остановлен"
        else
            echo -e "${YELLOW}[*]${NC} Демон не запущен"
        fi
        rm -f /var/run/anonshield/anonshield.pid
    else
        # Попытка найти процесс
        pkill -f "anonshield.*--daemon"
        echo -e "${GREEN}[+]${NC} Все процессы AnonShield остановлены"
    fi
}

# Проверка статуса
check_status() {
    echo -e "${BLUE}[i]${NC} Статус AnonShield:"
    echo
    
    # Проверка демона
    if pgrep -f "anonshield.*--daemon" > /dev/null; then
        echo -e "  Демон: ${GREEN}Запущен${NC}"
    else
        echo -e "  Демон: ${RED}Остановлен${NC}"
    fi
    
    # Проверка Tor
    if pgrep -x "tor" > /dev/null; then
        echo -e "  Tor: ${GREEN}Активен${NC}"
    else
        echo -e "  Tor: ${RED}Неактивен${NC}"
    fi
    
    # Проверка OpenVPN
    if pgrep -x "openvpn" > /dev/null; then
        echo -e "  OpenVPN: ${GREEN}Подключен${NC}"
    else
        echo -e "  OpenVPN: ${RED}Отключен${NC}"
    fi
    
    # Проверка KillSwitch (iptables)
    if sudo iptables -L | grep -q "ANONSHIELD"; then
        echo -e "  KillSwitch: ${GREEN}Активен${NC}"
    else
        echo -e "  KillSwitch: ${RED}Неактивен${NC}"
    fi
    
    echo
}

# Показать помощь
show_help() {
    show_logo
    echo "Использование: $0 [ОПЦИИ]"
    echo
    echo "Опции:"
    echo "  --gui              Запуск в GUI режиме (по умолчанию)"
    echo "  --cli              Запуск в CLI режиме"
    echo "  --daemon           Запуск в режиме демона"
    echo "  --stop             Остановить демон"
    echo "  --status           Показать статус"
    echo "  --config <file>    Использовать указанный файл конфигурации"
    echo "  --level <level>    Установить уровень безопасности:"
    echo "                     minimal, standard, enhanced, high, maximum, paranoid, stealth"
    echo "  --connect <profile> Подключиться с указанным профилем:"
    echo "                     max_anon, max_speed, tor_only"
    echo "  --killswitch       Включить KillSwitch сразу"
    echo "  --verbose          Подробный вывод"
    echo "  --help             Показать эту справку"
    echo
    echo "Примеры:"
    echo "  $0                          # Запуск GUI"
    echo "  $0 --cli --level paranoid   # CLI с максимальной защитой"
    echo "  $0 --daemon --connect max_anon # Демон с максимальной анонимностью"
    echo
}

# Обработка аргументов
MODE="gui"
EXTRA_ARGS=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --gui)
            MODE="gui"
            shift
            ;;
        --cli)
            MODE="cli"
            shift
            ;;
        --daemon)
            MODE="daemon"
            shift
            ;;
        --stop)
            MODE="stop"
            shift
            ;;
        --status)
            MODE="status"
            shift
            ;;
        --help|-h)
            show_help
            exit 0
            ;;
        *)
            EXTRA_ARGS="$EXTRA_ARGS $1"
            shift
            ;;
    esac
done

# Главная логика
clear
show_logo

# Проверки
check_dependencies
check_permissions

# Запуск в зависимости от режима
case $MODE in
    gui)
        run_gui $EXTRA_ARGS
        ;;
    cli)
        run_cli $EXTRA_ARGS
        ;;
    daemon)
        run_daemon $EXTRA_ARGS
        ;;
    stop)
        stop_daemon
        ;;
    status)
        check_status
        ;;
    *)
        echo -e "${RED}[!]${NC} Неизвестный режим: $MODE"
        exit 1
        ;;
esac