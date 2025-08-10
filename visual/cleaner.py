#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Модуль очистки системы и анти-форензики для AnonShield
Безопасное удаление данных и следов активности
"""

import os
import sys
import shutil
import subprocess
import random
import string
import hashlib
import platform
import logging
from pathlib import Path
from typing import List, Dict, Optional, Set, Any
from datetime import datetime, timedelta
from dataclasses import dataclass
import json
import sqlite3
import glob

logger = logging.getLogger(__name__)


class CleanLevel:
    """Уровни очистки"""
    QUICK = 1      # Быстрая очистка (кэш, temp)
    STANDARD = 2   # Стандартная (+ логи, история)
    DEEP = 3       # Глубокая (+ метаданные, thumbnails)
    PARANOID = 4   # Параноидальная (+ RAM, swap, free space)
    FORENSIC = 5   # Анти-форензика (полное затирание)


@dataclass
class CleaningResult:
    """Результат очистки"""
    level: int
    start_time: datetime
    end_time: datetime
    items_cleaned: List[str]
    space_freed: int  # В байтах
    errors: List[str]
    success: bool


class SecureDelete:
    """Безопасное удаление файлов"""
    
    PATTERNS = {
        'zeros': b'\x00',
        'ones': b'\xFF',
        'random': None,
        'dod_3pass': ['zeros', 'ones', 'random'],
        'dod_7pass': ['random', 'ones', 'random', 'zeros', 'random', 'ones', 'random'],
        'gutmann': None  # 35-pass Gutmann method
    }
    
    def __init__(self, method: str = 'dod_3pass'):
        self.method = method
        self.use_native_tools = self._check_native_tools()
        
    def _check_native_tools(self) -> Dict[str, bool]:
        """Проверка доступности нативных утилит"""
        tools = {}
        
        # Linux утилиты
        for tool in ['shred', 'wipe', 'scrub', 'secure-delete']:
            tools[tool] = shutil.which(tool) is not None
            
        # Windows утилиты
        if platform.system() == 'Windows':
            tools['sdelete'] = shutil.which('sdelete') is not None
            tools['cipher'] = shutil.which('cipher') is not None
            
        return tools
    
    def delete_file(self, filepath: Path, passes: int = 3) -> bool:
        """Безопасное удаление файла"""
        try:
            filepath = Path(filepath)
            if not filepath.exists():
                return True
            
            # Использование нативных утилит если доступны
            if self.use_native_tools.get('shred'):
                return self._shred_file(filepath, passes)
            elif self.use_native_tools.get('wipe'):
                return self._wipe_file(filepath)
            else:
                # Ручная перезапись
                return self._manual_wipe(filepath, passes)
                
        except Exception as e:
            logger.error(f"Ошибка безопасного удаления {filepath}: {e}")
            return False
    
    def _shred_file(self, filepath: Path, passes: int) -> bool:
        """Удаление через shred"""
        try:
            cmd = ['shred', '-vfz', f'-n{passes}', str(filepath)]
            result = subprocess.run(cmd, capture_output=True)
            return result.returncode == 0
        except:
            return False
    
    def _wipe_file(self, filepath: Path) -> bool:
        """Удаление через wipe"""
        try:
            cmd = ['wipe', '-rf', str(filepath)]
            result = subprocess.run(cmd, capture_output=True)
            return result.returncode == 0
        except:
            return False
    
    def _manual_wipe(self, filepath: Path, passes: int) -> bool:
        """Ручная перезапись файла"""
        try:
            filesize = filepath.stat().st_size
            
            with open(filepath, 'rb+') as f:
                for pass_num in range(passes):
                    f.seek(0)
                    
                    # Выбор паттерна для записи
                    if pass_num == 0:
                        # Первый проход - нули
                        data = b'\x00' * min(4096, filesize)
                    elif pass_num == passes - 1:
                        # Последний проход - случайные данные
                        data = os.urandom(min(4096, filesize))
                    else:
                        # Промежуточные проходы - чередование
                        data = b'\xFF' * min(4096, filesize) if pass_num % 2 else b'\x00' * min(4096, filesize)
                    
                    # Запись блоками
                    written = 0
                    while written < filesize:
                        chunk_size = min(len(data), filesize - written)
                        f.write(data[:chunk_size])
                        written += chunk_size
                    
                    f.flush()
                    os.fsync(f.fileno())
            
            # Переименование перед удалением
            random_name = filepath.parent / ''.join(random.choices(string.ascii_letters, k=16))
            filepath.rename(random_name)
            
            # Удаление
            random_name.unlink()
            return True
            
        except Exception as e:
            logger.error(f"Ошибка ручной перезаписи: {e}")
            # Попытка обычного удаления
            try:
                filepath.unlink()
            except:
                pass
            return False
    
    def wipe_directory(self, dirpath: Path) -> bool:
        """Безопасное удаление директории"""
        try:
            dirpath = Path(dirpath)
            if not dirpath.exists():
                return True
            
            # Рекурсивное удаление файлов
            for item in dirpath.rglob('*'):
                if item.is_file():
                    self.delete_file(item)
            
            # Удаление пустых директорий
            shutil.rmtree(dirpath, ignore_errors=True)
            return not dirpath.exists()
            
        except Exception as e:
            logger.error(f"Ошибка удаления директории {dirpath}: {e}")
            return False


class SystemCleaner:
    """Очистка системы от следов активности"""
    
    def __init__(self):
        self.secure_delete = SecureDelete()
        self.cleaned_items = []
        self.space_freed = 0
        self.errors = []
        
    def clean(self, level: int = CleanLevel.STANDARD) -> CleaningResult:
        """Выполнить очистку заданного уровня"""
        start_time = datetime.now()
        self.cleaned_items = []
        self.space_freed = 0
        self.errors = []
        
        logger.info(f"Запуск очистки уровня {level}")
        
        try:
            # Уровень 1: Быстрая очистка
            if level >= CleanLevel.QUICK:
                self._clean_temp_files()
                self._clean_cache()
                self._clean_trash()
            
            # Уровень 2: Стандартная
            if level >= CleanLevel.STANDARD:
                self._clean_logs()
                self._clean_bash_history()
                self._clean_browser_data()
                self._clean_recent_documents()
            
            # Уровень 3: Глубокая
            if level >= CleanLevel.DEEP:
                self._clean_thumbnails()
                self._clean_metadata()
                self._clean_dns_cache()
                self._clean_font_cache()
                self._clean_application_cache()
            
            # Уровень 4: Параноидальная
            if level >= CleanLevel.PARANOID:
                self._clean_swap()
                self._clean_ram()
                self._wipe_free_space()
                self._clean_journal()
            
            # Уровень 5: Анти-форензика
            if level >= CleanLevel.FORENSIC:
                self._destroy_logs()
                self._falsify_timestamps()
                self._corrupt_forensic_artifacts()
                self._overwrite_slack_space()
            
            success = len(self.errors) == 0
            
        except Exception as e:
            logger.error(f"Критическая ошибка очистки: {e}")
            self.errors.append(str(e))
            success = False
        
        return CleaningResult(
            level=level,
            start_time=start_time,
            end_time=datetime.now(),
            items_cleaned=self.cleaned_items,
            space_freed=self.space_freed,
            errors=self.errors,
            success=success
        )
    
    def _clean_temp_files(self):
        """Очистка временных файлов"""
        temp_dirs = [
            '/tmp',
            '/var/tmp',
            '/var/cache',
            Path.home() / '.cache',
            Path('/run/user') / str(os.getuid()) if os.path.exists('/run/user') else None
        ]
        
        for temp_dir in temp_dirs:
            if temp_dir and Path(temp_dir).exists():
                self._clean_directory(temp_dir, keep_dir=True)
    
    def _clean_cache(self):
        """Очистка кэша приложений"""
        cache_dirs = [
            Path.home() / '.cache',
            Path.home() / '.local/share/Trash',
            Path.home() / '.thumbnails',
            Path.home() / '.thumb',
            '/var/cache/apt/archives',
            '/var/cache/yum',
            '/var/cache/pacman/pkg'
        ]
        
        for cache_dir in cache_dirs:
            if cache_dir.exists():
                self._clean_directory(cache_dir, keep_dir=True)
    
    def _clean_trash(self):
        """Очистка корзины"""
        trash_dirs = [
            Path.home() / '.local/share/Trash',
            Path.home() / '.Trash',
            Path('/root/.local/share/Trash'),
            Path('/root/.Trash')
        ]
        
        for trash_dir in trash_dirs:
            if trash_dir.exists():
                self._clean_directory(trash_dir, keep_dir=True)
    
    def _clean_logs(self):
        """Очистка системных логов"""
        log_locations = [
            '/var/log',
            Path.home() / '.local/share',
            '/var/log/journal',
            '/var/log/audit'
        ]
        
        for log_dir in log_locations:
            if Path(log_dir).exists():
                for log_file in Path(log_dir).rglob('*.log*'):
                    self._secure_delete_file(log_file)
                    
        # Очистка journald
        try:
            subprocess.run(['journalctl', '--rotate'], capture_output=True)
            subprocess.run(['journalctl', '--vacuum-time=1s'], capture_output=True)
            self.cleaned_items.append('systemd journal')
        except:
            pass
    
    def _clean_bash_history(self):
        """Очистка истории командной строки"""
        history_files = [
            Path.home() / '.bash_history',
            Path.home() / '.zsh_history',
            Path.home() / '.fish_history',
            Path.home() / '.python_history',
            Path.home() / '.mysql_history',
            Path.home() / '.psql_history',
            Path.home() / '.sqlite_history',
            Path.home() / '.lesshst',
            Path.home() / '.viminfo',
            Path('/root/.bash_history'),
            Path('/root/.zsh_history')
        ]
        
        for history_file in history_files:
            if history_file.exists():
                self._secure_delete_file(history_file)
                # Создаем пустой файл
                history_file.touch()
                self.cleaned_items.append(str(history_file))
        
        # Очистка текущей сессии
        try:
            subprocess.run(['history', '-c'], shell=True, capture_output=True)
        except:
            pass
    
    def _clean_browser_data(self):
        """Очистка данных браузеров"""
        # Firefox
        firefox_paths = [
            Path.home() / '.mozilla/firefox',
            Path.home() / '.cache/mozilla/firefox'
        ]
        
        for firefox_path in firefox_paths:
            if firefox_path.exists():
                for profile in firefox_path.glob('*.default*'):
                    self._clean_firefox_profile(profile)
        
        # Chrome/Chromium
        chrome_paths = [
            Path.home() / '.config/google-chrome',
            Path.home() / '.config/chromium',
            Path.home() / '.cache/google-chrome',
            Path.home() / '.cache/chromium'
        ]
        
        for chrome_path in chrome_paths:
            if chrome_path.exists():
                self._clean_chrome_profile(chrome_path)
    
    def _clean_firefox_profile(self, profile_path: Path):
        """Очистка профиля Firefox"""
        items_to_clean = [
            'cookies.sqlite',
            'places.sqlite',
            'formhistory.sqlite',
            'downloads.sqlite',
            'sessionstore.js',
            'sessionstore.bak',
            'cache2/*',
            'startupCache/*',
            'thumbnails/*'
        ]
        
        for item in items_to_clean:
            for file_path in profile_path.glob(item):
                self._secure_delete_file(file_path)
    
    def _clean_chrome_profile(self, profile_path: Path):
        """Очистка профиля Chrome"""
        items_to_clean = [
            'History',
            'Cookies',
            'Cache/*',
            'Code Cache/*',
            'Local Storage/*',
            'Session Storage/*',
            'Downloads',
            'Thumbnails'
        ]
        
        for item in items_to_clean:
            for file_path in profile_path.glob(item):
                self._secure_delete_file(file_path)
    
    def _clean_recent_documents(self):
        """Очистка списка недавних документов"""
        recent_files = [
            Path.home() / '.local/share/recently-used.xbel',
            Path.home() / '.recently-used',
            Path.home() / '.recently-used.xbel'
        ]
        
        for recent_file in recent_files:
            if recent_file.exists():
                self._secure_delete_file(recent_file)
    
    def _clean_thumbnails(self):
        """Очистка миниатюр"""
        thumbnail_dirs = [
            Path.home() / '.thumbnails',
            Path.home() / '.cache/thumbnails',
            Path.home() / '.thumb'
        ]
        
        for thumb_dir in thumbnail_dirs:
            if thumb_dir.exists():
                self._clean_directory(thumb_dir, keep_dir=True)
    
    def _clean_metadata(self):
        """Очистка метаданных файлов"""
        # Используем exiftool если доступен
        if shutil.which('exiftool'):
            media_dirs = [
                Path.home() / 'Pictures',
                Path.home() / 'Documents',
                Path.home() / 'Downloads'
            ]
            
            for media_dir in media_dirs:
                if media_dir.exists():
                    try:
                        subprocess.run(
                            ['exiftool', '-all=', '-overwrite_original', '-r', str(media_dir)],
                            capture_output=True,
                            timeout=60
                        )
                        self.cleaned_items.append(f"Metadata in {media_dir}")
                    except:
                        pass
    
    def _clean_dns_cache(self):
        """Очистка DNS кэша"""
        try:
            # systemd-resolved
            subprocess.run(['systemd-resolve', '--flush-caches'], capture_output=True)
            subprocess.run(['resolvectl', 'flush-caches'], capture_output=True)
            
            # dnsmasq
            subprocess.run(['killall', '-HUP', 'dnsmasq'], capture_output=True)
            
            # nscd
            subprocess.run(['nscd', '-i', 'hosts'], capture_output=True)
            
            self.cleaned_items.append('DNS cache')
        except:
            pass
    
    def _clean_font_cache(self):
        """Очистка кэша шрифтов"""
        try:
            subprocess.run(['fc-cache', '-f'], capture_output=True)
            
            font_cache_dir = Path.home() / '.cache/fontconfig'
            if font_cache_dir.exists():
                self._clean_directory(font_cache_dir, keep_dir=True)
                
            self.cleaned_items.append('Font cache')
        except:
            pass
    
    def _clean_application_cache(self):
        """Очистка кэша приложений"""
        app_caches = [
            Path.home() / '.cache',
            Path.home() / '.config' / 'Code' / 'Cache',
            Path.home() / '.config' / 'discord' / 'Cache',
            Path.home() / '.config' / 'slack' / 'Cache',
            Path.home() / '.config' / 'teams' / 'Cache'
        ]
        
        for cache_dir in app_caches:
            if cache_dir.exists():
                self._clean_directory(cache_dir, keep_dir=True)
    
    def _clean_swap(self):
        """Очистка swap"""
        try:
            # Отключение swap
            subprocess.run(['swapoff', '-a'], capture_output=True)
            
            # Поиск swap файлов
            swap_files = ['/swapfile', '/swap']
            for swap_file in swap_files:
                if Path(swap_file).exists():
                    self.secure_delete.delete_file(Path(swap_file))
            
            # Пересоздание swap
            subprocess.run(['mkswap', '/swapfile'], capture_output=True)
            subprocess.run(['swapon', '-a'], capture_output=True)
            
            self.cleaned_items.append('Swap space')
        except:
            pass
    
    def _clean_ram(self):
        """Очистка оперативной памяти"""
        try:
            # Сброс страничного кэша
            subprocess.run(['sync'], capture_output=True)
            
            # Очистка кэшей
            with open('/proc/sys/vm/drop_caches', 'w') as f:
                f.write('3')
            
            # Использование secure-delete если доступен
            if shutil.which('smem'):
                subprocess.run(['smem', '-ll', '-v'], capture_output=True, timeout=60)
            elif shutil.which('sdmem'):
                subprocess.run(['sdmem', '-v'], capture_output=True, timeout=60)
            
            self.cleaned_items.append('RAM')
        except:
            pass
    
    def _wipe_free_space(self):
        """Затирание свободного места на диске"""
        try:
            # Создание большого файла со случайными данными
            wipe_file = Path('/tmp/.wipe_free_space')
            
            # Заполнение свободного места
            with open(wipe_file, 'wb') as f:
                chunk = os.urandom(1024 * 1024)  # 1MB chunk
                try:
                    while True:
                        f.write(chunk)
                except OSError:
                    # Диск заполнен
                    pass
            
            # Удаление файла
            wipe_file.unlink()
            
            self.cleaned_items.append('Free disk space')
        except:
            pass
    
    def _clean_journal(self):
        """Очистка системного журнала"""
        try:
            # journald
            subprocess.run(['journalctl', '--rotate'], capture_output=True)
            subprocess.run(['journalctl', '--vacuum-time=1s'], capture_output=True)
            
            # syslog
            syslog_files = [
                '/var/log/syslog',
                '/var/log/messages',
                '/var/log/kern.log',
                '/var/log/auth.log'
            ]
            
            for log_file in syslog_files:
                if Path(log_file).exists():
                    Path(log_file).write_text('')
                    
            self.cleaned_items.append('System journals')
        except:
            pass
    
    def _destroy_logs(self):
        """Полное уничтожение логов"""
        log_dirs = ['/var/log', '/var/log/audit', '/var/log/journal']
        
        for log_dir in log_dirs:
            if Path(log_dir).exists():
                for log_file in Path(log_dir).rglob('*'):
                    if log_file.is_file():
                        # Перезапись случайными данными
                        try:
                            size = log_file.stat().st_size
                            log_file.write_bytes(os.urandom(min(size, 1024)))
                        except:
                            pass
                        
                        self.secure_delete.delete_file(log_file, passes=7)
    
    def _falsify_timestamps(self):
        """Фальсификация временных меток"""
        try:
            # Случайная дата в прошлом
            random_date = datetime.now() - timedelta(days=random.randint(30, 365))
            timestamp = random_date.timestamp()
            
            # Изменение времени доступа и модификации для home директории
            for item in Path.home().iterdir():
                try:
                    os.utime(item, (timestamp, timestamp))
                except:
                    pass
                    
            self.cleaned_items.append('Timestamps falsified')
        except:
            pass
    
    def _corrupt_forensic_artifacts(self):
        """Повреждение форензик артефактов"""
        artifacts = [
            '/var/lib/systemd/coredump',
            '/var/crash',
            Path.home() / '.xsession-errors'
        ]
        
        for artifact in artifacts:
            if Path(artifact).exists():
                if Path(artifact).is_dir():
                    self._clean_directory(Path(artifact))
                else:
                    self.secure_delete.delete_file(Path(artifact), passes=7)
    
    def _overwrite_slack_space(self):
        """Перезапись slack space"""
        try:
            # Используем dd для записи случайных данных в конец раздела
            partitions = subprocess.run(
                ['df', '-h'],
                capture_output=True,
                text=True
            ).stdout.splitlines()
            
            for partition in partitions[1:]:
                parts = partition.split()
                if len(parts) >= 6 and parts[5].startswith('/'):
                    mount_point = parts[5]
                    
                    # Создание файла для заполнения slack space
                    slack_file = Path(mount_point) / '.slack_wipe'
                    try:
                        with open(slack_file, 'wb') as f:
                            f.write(os.urandom(4096))
                        slack_file.unlink()
                    except:
                        pass
                        
            self.cleaned_items.append('Slack space')
        except:
            pass
    
    def _secure_delete_file(self, filepath: Path):
        """Безопасное удаление файла с учетом статистики"""
        try:
            if filepath.exists():
                size = filepath.stat().st_size if filepath.is_file() else 0
                
                if filepath.is_dir():
                    self.secure_delete.wipe_directory(filepath)
                else:
                    self.secure_delete.delete_file(filepath)
                
                self.space_freed += size
                self.cleaned_items.append(str(filepath))
        except Exception as e:
            self.errors.append(f"Failed to delete {filepath}: {e}")
    
    def _clean_directory(self, dirpath: Path, keep_dir: bool = False):
        """Очистка директории"""
        try:
            if not dirpath.exists():
                return
            
            for item in dirpath.iterdir():
                if item.is_file():
                    self._secure_delete_file(item)
                elif item.is_dir():
                    self._clean_directory(item, keep_dir=False)
            
            if not keep_dir:
                dirpath.rmdir()
                
        except Exception as e:
            self.errors.append(f"Failed to clean {dirpath}: {e}")


class PrivacyProtector:
    """Защита приватности и анонимности"""
    
    def __init__(self):
        self.cleaner = SystemCleaner()
        
    def enable_privacy_mode(self):
        """Включение режима приватности"""
        actions = []
        
        # Отключение истории bash
        self._disable_bash_history()
        actions.append("Bash history disabled")
        
        # Настройка tmpfs для /tmp
        self._setup_tmpfs()
        actions.append("TMPFS configured")
        
        # Отключение coredumps
        self._disable_coredumps()
        actions.append("Coredumps disabled")
        
        # Настройка безопасного удаления
        self._configure_secure_delete()
        actions.append("Secure delete configured")
        
        return actions
    
    def _disable_bash_history(self):
        """Отключение истории bash"""
        try:
            # Добавление в .bashrc
            bashrc = Path.home() / '.bashrc'
            if bashrc.exists():
                content = bashrc.read_text()
                if 'HISTSIZE=0' not in content:
                    with open(bashrc, 'a') as f:
                        f.write('\n# AnonShield Privacy\n')
                        f.write('unset HISTFILE\n')
                        f.write('HISTSIZE=0\n')
                        f.write('HISTFILESIZE=0\n')
            
            # Текущая сессия
            os.environ['HISTSIZE'] = '0'
            os.environ.pop('HISTFILE', None)
            
        except Exception as e:
            logger.error(f"Ошибка отключения истории: {e}")
    
    def _setup_tmpfs(self):
        """Настройка tmpfs для временных файлов"""
        try:
            # Проверка /etc/fstab
            fstab = Path('/etc/fstab')
            if fstab.exists():
                content = fstab.read_text()
                
                if 'tmpfs /tmp' not in content:
                    # Добавление tmpfs для /tmp
                    with open(fstab, 'a') as f:
                        f.write('\n# AnonShield TMPFS\n')
                        f.write('tmpfs /tmp tmpfs defaults,noatime,mode=1777,size=2G 0 0\n')
                        f.write('tmpfs /var/tmp tmpfs defaults,noatime,mode=1777,size=1G 0 0\n')
            
            # Монтирование без перезагрузки
            subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', '/tmp'], capture_output=True)
            
        except Exception as e:
            logger.error(f"Ошибка настройки tmpfs: {e}")
    
    def _disable_coredumps(self):
        """Отключение coredumps"""
        try:
            # ulimit
            subprocess.run(['ulimit', '-c', '0'], shell=True, capture_output=True)
            
            # sysctl
            with open('/etc/sysctl.d/50-coredump.conf', 'w') as f:
                f.write('kernel.core_pattern=|/bin/false\n')
                f.write('fs.suid_dumpable=0\n')
            
            subprocess.run(['sysctl', '-p', '/etc/sysctl.d/50-coredump.conf'], capture_output=True)
            
            # systemd-coredump
            coredump_conf = Path('/etc/systemd/coredump.conf')
            if coredump_conf.exists():
                with open(coredump_conf, 'a') as f:
                    f.write('\n[Coredump]\n')
                    f.write('Storage=none\n')
                    f.write('ProcessSizeMax=0\n')
            
        except Exception as e:
            logger.error(f"Ошибка отключения coredumps: {e}")
    
    def _configure_secure_delete(self):
        """Настройка безопасного удаления по умолчанию"""
        try:
            # Создание алиасов
            bashrc = Path.home() / '.bashrc'
            if bashrc.exists():
                with open(bashrc, 'a') as f:
                    f.write('\n# AnonShield Secure Delete\n')
                    f.write('alias rm="shred -vfz"\n')
                    f.write('alias srm="shred -vfz -n 7"\n')
                    
        except Exception as e:
            logger.error(f"Ошибка настройки secure delete: {e}")


class CleanerScheduler:
    """Планировщик автоматической очистки"""
    
    def __init__(self):
        self.cleaner = SystemCleaner()
        self.schedule_file = Path.home() / '.anonshield/cleaner_schedule.json'
        self.schedule = self._load_schedule()
        
    def _load_schedule(self) -> Dict:
        """Загрузка расписания"""
        if self.schedule_file.exists():
            try:
                return json.loads(self.schedule_file.read_text())
            except:
                pass
        
        return {
            'auto_clean': True,
            'interval_hours': 24,
            'level': CleanLevel.STANDARD,
            'last_run': None,
            'next_run': None
        }
    
    def save_schedule(self):
        """Сохранение расписания"""
        self.schedule_file.parent.mkdir(parents=True, exist_ok=True)
        self.schedule_file.write_text(json.dumps(self.schedule, indent=2, default=str))
    
    def setup_cron(self):
        """Настройка cron задания"""
        try:
            cron_cmd = f"0 */{self.schedule['interval_hours']} * * * /usr/bin/python3 {__file__} --auto-clean"
            
            # Добавление в crontab
            current_cron = subprocess.run(['crontab', '-l'], capture_output=True, text=True).stdout
            
            if 'anonshield' not in current_cron.lower():
                with subprocess.Popen(['crontab', '-'], stdin=subprocess.PIPE, text=True) as proc:
                    proc.communicate(input=current_cron + f"\n# AnonShield Auto Clean\n{cron_cmd}\n")
                    
            logger.info("Cron задание настроено")
            
        except Exception as e:
            logger.error(f"Ошибка настройки cron: {e}")
    
    def run_scheduled_clean(self):
        """Запуск запланированной очистки"""
        if not self.schedule['auto_clean']:
            return
        
        # Проверка времени последнего запуска
        if self.schedule['last_run']:
            last_run = datetime.fromisoformat(self.schedule['last_run'])
            hours_passed = (datetime.now() - last_run).total_seconds() / 3600
            
            if hours_passed < self.schedule['interval_hours']:
                return
        
        # Запуск очистки
        logger.info("Запуск запланированной очистки")
        result = self.cleaner.clean(self.schedule['level'])
        
        # Обновление расписания
        self.schedule['last_run'] = datetime.now().isoformat()
        self.schedule['next_run'] = (datetime.now() + timedelta(hours=self.schedule['interval_hours'])).isoformat()
        self.save_schedule()
        
        return result


# Главная функция для CLI
def main():
    """CLI интерфейс для очистки"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AnonShield System Cleaner')
    parser.add_argument('--level', type=int, default=2, 
                       help='Cleaning level (1-5)')
    parser.add_argument('--auto-clean', action='store_true',
                       help='Run scheduled cleaning')
    parser.add_argument('--privacy-mode', action='store_true',
                       help='Enable privacy mode')
    parser.add_argument('--secure-delete', type=str,
                       help='Securely delete file or directory')
    
    args = parser.parse_args()
    
    if args.auto_clean:
        scheduler = CleanerScheduler()
        result = scheduler.run_scheduled_clean()
        if result:
            print(f"Очищено элементов: {len(result.items_cleaned)}")
            print(f"Освобождено места: {result.space_freed / (1024*1024):.2f} MB")
    
    elif args.privacy_mode:
        protector = PrivacyProtector()
        actions = protector.enable_privacy_mode()
        print("Режим приватности включен:")
        for action in actions:
            print(f"  ✓ {action}")
    
    elif args.secure_delete:
        secure_del = SecureDelete()
        path = Path(args.secure_delete)
        
        if path.is_dir():
            success = secure_del.wipe_directory(path)
        else:
            success = secure_del.delete_file(path)
        
        if success:
            print(f"✓ Безопасно удалено: {path}")
        else:
            print(f"✗ Ошибка удаления: {path}")
    
    else:
        cleaner = SystemCleaner()
        print(f"Запуск очистки уровня {args.level}...")
        
        result = cleaner.clean(args.level)
        
        print(f"\n=== РЕЗУЛЬТАТЫ ОЧИСТКИ ===")
        print(f"Уровень: {result.level}")
        print(f"Время: {(result.end_time - result.start_time).total_seconds():.2f} сек")
        print(f"Очищено элементов: {len(result.items_cleaned)}")
        print(f"Освобождено места: {result.space_freed / (1024*1024):.2f} MB")
        
        if result.errors:
            print(f"\nОшибки ({len(result.errors)}):")
            for error in result.errors[:5]:
                print(f"  - {error}")
        
        print(f"\nСтатус: {'✓ Успешно' if result.success else '✗ С ошибками'}")


if __name__ == "__main__":
    main()