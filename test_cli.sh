#!/bin/bash

# Быстрый тест CLI режима
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export PYTHONIOENCODING=utf-8

cd /opt/anonshield

echo "Тестовый запуск AnonShield CLI..."
echo "=================================="
echo

python3 -c "
import sys
import os
sys.path.insert(0, '/opt/anonshield')

# Проверка импортов
try:
    from core.route_manager import RouteManager, RouteType, RouteStatus
    print('✓ RouteManager загружен успешно')
except Exception as e:
    print(f'✗ Ошибка RouteManager: {e}')
    
try:
    from core.firewall_complete import CompleteFirewallSystem, SecurityLevel
    print('✓ Firewall система загружена')
except Exception as e:
    print(f'✗ Ошибка Firewall: {e}')

print()
print('Запуск CLI интерфейса...')
print()
"

# Запуск основной программы
python3 main.py --cli
