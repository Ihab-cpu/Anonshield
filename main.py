#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AnonShield - Maximum Anonymity & Security System
Главный файл приложения
"""

import sys
import os
import argparse
import logging
import signal
import time
from pathlib import Path
from typing import Optional

# Добавление путей к модулям
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Настройка логирования
def setup_logging(verbose: bool = False):
    """Настройка системы логирования"""
    log_level = logging.DEBUG if verbose else logging.INFO
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    
    # Создание директории для логов
    log_dir = Path('/var/log/anonshield')
    log_dir.mkdir(parents=True, exist_ok=True)
    
    # Настройка логгера
    logging.basicConfig(
        level=log_level,
        format=log_format,
        handlers=[
            logging.FileHandler(log_dir / 'anonshield.log'),
            logging.StreamHandler()
        ]
    )
    
    return logging.getLogger(__name__)


def run_gui(args):
    """Запуск GUI версии"""
    try:
        from PyQt6.QtWidgets import QApplication
        from gui.gui_main_window import MainWindow
        
        app = QApplication(sys.argv)
        app.setApplicationName("AnonShield")
        app.setOrganizationName("AnonShield")
        
        # Установка темы
        app.setStyleSheet("""
            QWidget {
                background-color: #0a0e1a;
                color: #ffffff;
                font-family: 'Segoe UI', 'Arial', sans-serif;
            }
        """)
        
        # Создание главного окна
        window = MainWindow()
        
        # Применение аргументов командной строки
        if args.level:
            window.security_combo.setCurrentText(args.level.title())
        
        if args.connect:
            window.profile_combo.setCurrentText(args.connect)
            window.connect()
        
        if args.killswitch:
            window.toggleKillSwitch()
        
        window.show()
        
        # Обработка сигналов
        signal.signal(signal.SIGINT, lambda s, f: app.quit())
        signal.signal(signal.SIGTERM, lambda s, f: app.quit())
        
        sys.exit(app.exec())
        
    except ImportError as e:
        logger.error(f"Не удалось запустить GUI: {e}")
        logger.info("Используйте --cli для запуска в консольном режиме")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Ошибка GUI: {e}")
        sys.exit(1)


def run_cli(args):
    """Запуск CLI версии"""
    try:
        from core.firewall_complete import CompleteFirewallSystem, SecurityLevel
        from core.route_manager import RouteManager
        
        print("""
╔═══════════════════════════════════════════╗
║     AnonShield - CLI Mode                 ║
║     Maximum Anonymity & Security          ║
╚═══════════════════════════════════════════╝
        """)
        
        # Инициализация систем
        firewall = CompleteFirewallSystem()
        route_manager = RouteManager()
        
        # Установка уровня безопасности
        if args.level:
            level_map = {
                'minimal': SecurityLevel.MINIMAL,
                'standard': SecurityLevel.STANDARD,
                'enhanced': SecurityLevel.ENHANCED,
                'high': SecurityLevel.HIGH,
                'maximum': SecurityLevel.MAXIMUM,
                'paranoid': SecurityLevel.PARANOID,
                'stealth': SecurityLevel.STEALTH
            }
            security_level = level_map.get(args.level, SecurityLevel.STANDARD)
        else:
            security_level = SecurityLevel.STANDARD
        
        # Запуск системы защиты
        print(f"[*] Запуск системы защиты (уровень: {security_level.name})...")
        if not firewall.start(security_level):
            print("[!] Не удалось запустить систему защиты")
            sys.exit(1)
        
        print("[+] Система защиты активирована")
        
        # Подключение если указан профиль
        if args.connect:
            print(f"[*] Подключение с профилем: {args.connect}")
            chain = route_manager.build_chain(args.connect)
            if route_manager.start_chain(chain):
                print("[+] Соединение установлено")
            else:
                print("[!] Не удалось установить соединение")
        
        # KillSwitch
        if args.killswitch:
            print("[*] Включение KillSwitch...")
            firewall.killswitch.enable()
            print("[+] KillSwitch активирован")
        
        # Интерактивный режим
        print("\n[i] Нажмите Ctrl+C для выхода")
        print("[i] Команды: status, connect, disconnect, killswitch, level, quit\n")
        
        try:
            while True:
                cmd = input("AnonShield> ").strip().lower()
                
                if cmd == "quit" or cmd == "exit":
                    break
                    
                elif cmd == "status":
                    status = firewall.get_status()
                    print(f"Уровень безопасности: {status['security_level']}")
                    print(f"Уровень угрозы: {status['threat_level']}")
                    print(f"KillSwitch: {'Включен' if status['components']['killswitch'] else 'Выключен'}")
                    
                    chain_status = route_manager.get_chain_status()
                    if chain_status['active']:
                        print(f"Маршрут: Активен")
                        print(f"IP: {chain_status['current_ip']}")
                        for node in chain_status['nodes']:
                            print(f"  - {node['type']}: {node['status']}")
                    else:
                        print("Маршрут: Неактивен")
                
                elif cmd == "connect":
                    profile = input("Профиль (max_anon/max_speed/tor_only): ").strip()
                    chain = route_manager.build_chain(profile)
                    if route_manager.start_chain(chain):
                        print("[+] Подключено")
                    else:
                        print("[!] Ошибка подключения")
                
                elif cmd == "disconnect":
                    route_manager.stop_chain()
                    print("[+] Отключено")
                
                elif cmd == "killswitch":
                    if firewall.killswitch.enabled:
                        firewall.killswitch.disable()
                        print("[+] KillSwitch отключен")
                    else:
                        firewall.killswitch.enable()
                        print("[+] KillSwitch включен")
                
                elif cmd.startswith("level"):
                    parts = cmd.split()
                    if len(parts) == 2:
                        level_name = parts[1].upper()
                        try:
                            new_level = SecurityLevel[level_name]
                            firewall.set_security_level(new_level)
                            print(f"[+] Уровень изменен на {level_name}")
                        except KeyError:
                            print("[!] Неверный уровень")
                    else:
                        print("Использование: level <minimal|standard|enhanced|high|maximum|paranoid|stealth>")
                
                elif cmd == "help":
                    print("Команды:")
                    print("  status     - Показать статус")
                    print("  connect    - Установить соединение")
                    print("  disconnect - Разорвать соединение")
                    print("  killswitch - Переключить KillSwitch")
                    print("  level <x>  - Изменить уровень безопасности")
                    print("  quit       - Выход")
                
                elif cmd:
                    print(f"[!] Неизвестная команда: {cmd}")
                    print("[i] Введите 'help' для справки")
                    
        except KeyboardInterrupt:
            print("\n[*] Завершение работы...")
        
        # Очистка
        route_manager.stop_chain()
        firewall.stop()
        print("[+] Система остановлена")
        
    except ImportError as e:
        logger.error(f"Не удалось запустить CLI: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Ошибка CLI: {e}")
        sys.exit(1)


def run_daemon(args):
    """Запуск в режиме демона"""
    try:
        from core.firewall_complete import CompleteFirewallSystem, SecurityLevel
        from core.route_manager import RouteManager
        import daemon
        import daemon.pidfile
        
        pidfile = daemon.pidfile.PIDLockFile('/var/run/anonshield/anonshield.pid')
        
        def daemon_main():
            """Главная функция демона"""
            logger.info("AnonShield демон запущен")
            
            # Инициализация
            firewall = CompleteFirewallSystem()
            route_manager = RouteManager()
            
            # Установка уровня безопасности
            level = SecurityLevel.STANDARD
            if args.level:
                level_map = {
                    'minimal': SecurityLevel.MINIMAL,
                    'standard': SecurityLevel.STANDARD,
                    'enhanced': SecurityLevel.ENHANCED,
                    'high': SecurityLevel.HIGH,
                    'maximum': SecurityLevel.MAXIMUM,
                    'paranoid': SecurityLevel.PARANOID,
                    'stealth': SecurityLevel.STEALTH
                }
                level = level_map.get(args.level, SecurityLevel.STANDARD)
            
            # Запуск защиты
            firewall.start(level)
            
            # Автоподключение
            if args.connect:
                chain = route_manager.build_chain(args.connect)
                route_manager.start_chain(chain)
            
            # KillSwitch
            if args.killswitch:
                firewall.killswitch.enable()
            
            # Обработка сигналов
            def signal_handler(signum, frame):
                logger.info("Получен сигнал остановки")
                route_manager.stop_chain()
                firewall.stop()
                sys.exit(0)
            
            signal.signal(signal.SIGTERM, signal_handler)
            signal.signal(signal.SIGINT, signal_handler)
            
            # Главный цикл
            while True:
                time.sleep(60)
                
                # Проверка статуса
                status = firewall.get_status()
                if status['threat_level'] == 'critical':
                    logger.critical("Обнаружена критическая угроза!")
                    # Автоматические действия...
        
        # Запуск демона
        with daemon.DaemonContext(
            pidfile=pidfile,
            working_directory='/opt/anonshield',
            umask=0o002,
            stdout=open('/var/log/anonshield/daemon.log', 'a'),
            stderr=open('/var/log/anonshield/daemon.log', 'a')
        ):
            daemon_main()
            
    except ImportError:
        # Fallback без python-daemon
        logger.warning("python-daemon не установлен, запуск в простом фоновом режиме")
        
        # Форк процесса
        pid = os.fork()
        if pid > 0:
            # Родительский процесс
            print(f"[+] Демон запущен с PID: {pid}")
            sys.exit(0)
        
        # Дочерний процесс
        os.setsid()
        os.umask(0)
        
        # Перенаправление вывода
        sys.stdout = open('/var/log/anonshield/daemon.log', 'a')
        sys.stderr = sys.stdout
        
        # Запуск
        logger.info("AnonShield демон запущен (простой режим)")
        
        from core.firewall_complete import CompleteFirewallSystem, SecurityLevel
        from core.route_manager import RouteManager
        
        firewall = CompleteFirewallSystem()
        route_manager = RouteManager()
        
        # Применение настроек
        level = SecurityLevel.STANDARD
        if args.level:
            level_map = {
                'minimal': SecurityLevel.MINIMAL,
                'standard': SecurityLevel.STANDARD,
                'enhanced': SecurityLevel.ENHANCED,
                'high': SecurityLevel.HIGH,
                'maximum': SecurityLevel.MAXIMUM,
                'paranoid': SecurityLevel.PARANOID,
                'stealth': SecurityLevel.STEALTH
            }
            level = level_map.get(args.level, SecurityLevel.STANDARD)
        
        firewall.start(level)
        
        if args.connect:
            chain = route_manager.build_chain(args.connect)
            route_manager.start_chain(chain)
        
        if args.killswitch:
            firewall.killswitch.enable()
        
        # Обработчик сигналов
        def cleanup(signum, frame):
            route_manager.stop_chain()
            firewall.stop()
            sys.exit(0)
        
        signal.signal(signal.SIGTERM, cleanup)
        signal.signal(signal.SIGINT, cleanup)
        
        # Главный цикл
        try:
            while True:
                time.sleep(60)
        except:
            cleanup(None, None)
            
    except Exception as e:
        logger.error(f"Ошибка демона: {e}")
        sys.exit(1)


def main():
    """Главная функция"""
    # Парсер аргументов
    parser = argparse.ArgumentParser(
        description='AnonShield - Maximum Anonymity & Security System',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  %(prog)s                          # Запуск GUI
  %(prog)s --cli --level paranoid   # CLI с максимальной защитой
  %(prog)s --daemon --connect max_anon # Демон с максимальной анонимностью
        """
    )
    
    # Режим запуска
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument('--gui', action='store_true', default=True,
                           help='Запуск в GUI режиме (по умолчанию)')
    mode_group.add_argument('--cli', action='store_true',
                           help='Запуск в CLI режиме')
    mode_group.add_argument('--daemon', action='store_true',
                           help='Запуск в режиме демона')
    
    # Опции
    parser.add_argument('--config', type=str,
                       help='Путь к файлу конфигурации')
    parser.add_argument('--level', type=str,
                       choices=['minimal', 'standard', 'enhanced', 'high', 
                               'maximum', 'paranoid', 'stealth'],
                       help='Уровень безопасности')
    parser.add_argument('--connect', type=str,
                       choices=['max_anon', 'max_speed', 'tor_only'],
                       help='Автоматическое подключение с профилем')
    parser.add_argument('--killswitch', action='store_true',
                       help='Включить KillSwitch при запуске')
    parser.add_argument('--verbose', action='store_true',
                       help='Подробный вывод')
    
    args = parser.parse_args()
    
    # Настройка логирования
    global logger
    logger = setup_logging(args.verbose)
    
    logger.info("Запуск AnonShield...")
    
    # Проверка прав
    if os.geteuid() == 0 and not args.daemon:
        logger.warning("Не рекомендуется запускать от root! Используйте обычного пользователя.")
        response = input("Продолжить? (y/n): ")
        if response.lower() != 'y':
            sys.exit(0)
    
    # Загрузка конфигурации если указана
    if args.config:
        config_path = Path(args.config)
        if config_path.exists():
            logger.info(f"Загрузка конфигурации из {config_path}")
            # TODO: Implement config loading
        else:
            logger.error(f"Файл конфигурации не найден: {config_path}")
            sys.exit(1)
    
    # Запуск в выбранном режиме
    try:
        if args.daemon:
            run_daemon(args)
        elif args.cli:
            run_cli(args)
        else:
            run_gui(args)
    except KeyboardInterrupt:
        logger.info("Получен сигнал прерывания")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Критическая ошибка: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()