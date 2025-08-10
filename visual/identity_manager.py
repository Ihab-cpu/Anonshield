#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Менеджер цифровых личностей для AnonShield
Создание и управление анонимными профилями
"""

import os
import json
import random
import string
import hashlib
import subprocess
import secrets
import sqlite3
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
import faker
import uuid
import base64
from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)

# Инициализация Faker для генерации данных
fake = faker.Faker(['ru_RU', 'en_US'])


@dataclass
class DigitalIdentity:
    """Цифровая личность"""
    identity_id: str
    name: str
    created_at: datetime
    
    # Персональные данные
    first_name: str = ""
    last_name: str = ""
    username: str = ""
    email: str = ""
    phone: str = ""
    birthdate: str = ""
    gender: str = ""
    
    # Адрес
    country: str = ""
    city: str = ""
    address: str = ""
    postal_code: str = ""
    
    # Сетевые параметры
    user_agent: str = ""
    browser_profile: str = ""
    timezone: str = ""
    language: str = ""
    screen_resolution: str = ""
    
    # Системные параметры
    mac_address: str = ""
    hostname: str = ""
    os_version: str = ""
    
    # Криптография
    pgp_key: str = ""
    bitcoin_address: str = ""
    
    # Социальные сети
    social_profiles: Dict[str, str] = field(default_factory=dict)
    
    # История использования
    usage_count: int = 0
    last_used: Optional[datetime] = None
    
    # Метки и заметки
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    
    # Статус
    active: bool = True
    compromised: bool = False


class IdentityGenerator:
    """Генератор личностей"""
    
    # Списки для генерации
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
    ]
    
    SCREEN_RESOLUTIONS = [
        "1920x1080", "1366x768", "1440x900", "1536x864",
        "1680x1050", "1280x1024", "1280x800", "2560x1440"
    ]
    
    TIMEZONES = [
        "Europe/Moscow", "Europe/London", "Europe/Berlin",
        "America/New_York", "America/Los_Angeles", "Asia/Tokyo",
        "Australia/Sydney", "America/Toronto"
    ]
    
    OS_VERSIONS = [
        "Windows 10 Pro", "Windows 11 Home", "Ubuntu 22.04",
        "macOS Ventura", "Fedora 39", "Debian 12"
    ]
    
    def __init__(self):
        self.fake_ru = faker.Faker('ru_RU')
        self.fake_en = faker.Faker('en_US')
        
    def generate_identity(self, locale: str = 'ru', profile_type: str = 'standard') -> DigitalIdentity:
        """Генерация новой личности"""
        
        # Выбор генератора по локали
        fake = self.fake_ru if locale == 'ru' else self.fake_en
        
        # Базовые данные
        identity_id = str(uuid.uuid4())[:8]
        gender = random.choice(['male', 'female'])
        
        if gender == 'male':
            first_name = fake.first_name_male()
            last_name = fake.last_name_male()
        else:
            first_name = fake.first_name_female()
            last_name = fake.last_name_female()
        
        # Генерация username
        username = self._generate_username(first_name, last_name)
        
        # Email
        email_providers = ['gmail.com', 'protonmail.com', 'tutanota.com', 'outlook.com']
        email = f"{username}@{random.choice(email_providers)}"
        
        # Создание личности
        identity = DigitalIdentity(
            identity_id=identity_id,
            name=f"{first_name} {last_name}",
            created_at=datetime.now(),
            first_name=first_name,
            last_name=last_name,
            username=username,
            email=email,
            phone=fake.phone_number(),
            birthdate=fake.date_of_birth(minimum_age=18, maximum_age=65).isoformat(),
            gender=gender,
            country=fake.country(),
            city=fake.city(),
            address=fake.street_address(),
            postal_code=fake.postcode(),
            user_agent=random.choice(self.USER_AGENTS),
            browser_profile=self._generate_browser_profile(),
            timezone=random.choice(self.TIMEZONES),
            language=locale,
            screen_resolution=random.choice(self.SCREEN_RESOLUTIONS),
            mac_address=self._generate_mac_address(),
            hostname=f"PC-{random.randint(1000, 9999)}",
            os_version=random.choice(self.OS_VERSIONS)
        )
        
        # Дополнительные параметры по типу профиля
        if profile_type == 'advanced':
            identity.pgp_key = self._generate_pgp_fingerprint()
            identity.bitcoin_address = self._generate_bitcoin_address()
            identity.social_profiles = self._generate_social_profiles(username)
        
        return identity
    
    def _generate_username(self, first_name: str, last_name: str) -> str:
        """Генерация username"""
        variants = [
            f"{first_name.lower()}{last_name.lower()}",
            f"{first_name.lower()}.{last_name.lower()}",
            f"{first_name.lower()}_{last_name.lower()}",
            f"{first_name[0].lower()}{last_name.lower()}",
            f"{first_name.lower()}{random.randint(100, 999)}"
        ]
        
        username = random.choice(variants)
        # Транслитерация для русских имен
        username = self._transliterate(username)
        
        return username
    
    def _transliterate(self, text: str) -> str:
        """Транслитерация кириллицы"""
        translit_dict = {
            'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd',
            'е': 'e', 'ё': 'yo', 'ж': 'zh', 'з': 'z', 'и': 'i',
            'й': 'y', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n',
            'о': 'o', 'п': 'p', 'р': 'r', 'с': 's', 'т': 't',
            'у': 'u', 'ф': 'f', 'х': 'h', 'ц': 'ts', 'ч': 'ch',
            'ш': 'sh', 'щ': 'sch', 'ъ': '', 'ы': 'y', 'ь': '',
            'э': 'e', 'ю': 'yu', 'я': 'ya'
        }
        
        result = ""
        for char in text.lower():
            result += translit_dict.get(char, char)
        
        return result
    
    def _generate_mac_address(self) -> str:
        """Генерация MAC адреса"""
        # Первые 3 октета - известные производители
        vendors = [
            "00:1B:44",  # Samsung
            "00:1E:C2",  # Apple
            "00:23:6C",  # Apple
            "00:50:56",  # VMware
            "08:00:27",  # VirtualBox
            "AC:DE:48",  # Private
        ]
        
        vendor = random.choice(vendors)
        # Последние 3 октета - случайные
        random_octets = ":".join([f"{random.randint(0, 255):02X}" for _ in range(3)])
        
        return f"{vendor}:{random_octets}"
    
    def _generate_browser_profile(self) -> str:
        """Генерация профиля браузера"""
        profiles = [
            "default", "work", "personal", "anonymous",
            f"profile_{random.randint(1, 9)}"
        ]
        return random.choice(profiles)
    
    def _generate_pgp_fingerprint(self) -> str:
        """Генерация PGP fingerprint"""
        # Формат: XXXX XXXX XXXX XXXX XXXX  XXXX XXXX XXXX XXXX XXXX
        fingerprint = ""
        for i in range(10):
            if i == 5:
                fingerprint += "  "
            elif i > 0:
                fingerprint += " "
            fingerprint += ''.join(random.choices('0123456789ABCDEF', k=4))
        
        return fingerprint
    
    def _generate_bitcoin_address(self) -> str:
        """Генерация Bitcoin адреса (тестовый)"""
        # Начинается с 1 или 3 для mainnet, bc1 для segwit
        prefix = random.choice(['1', '3', 'bc1'])
        
        if prefix == 'bc1':
            # Bech32 адрес
            chars = string.ascii_lowercase + string.digits
            # Исключаем 1, b, i, o
            chars = chars.replace('1', '').replace('b', '').replace('i', '').replace('o', '')
            address = prefix + ''.join(random.choices(chars, k=39))
        else:
            # Legacy адрес
            chars = string.ascii_letters + string.digits
            # Исключаем 0, O, I, l
            chars = chars.replace('0', '').replace('O', '').replace('I', '').replace('l', '')
            length = random.randint(26, 34)
            address = prefix + ''.join(random.choices(chars, k=length))
        
        return address
    
    def _generate_social_profiles(self, username: str) -> Dict[str, str]:
        """Генерация профилей соцсетей"""
        return {
            'twitter': f"@{username}",
            'telegram': f"@{username}",
            'github': f"github.com/{username}",
            'reddit': f"u/{username}",
            'discord': f"{username}#{random.randint(1000, 9999)}"
        }


class IdentityManager:
    """Менеджер личностей"""
    
    def __init__(self, db_path: str = None):
        self.db_path = Path(db_path) if db_path else Path.home() / '.anonshield/identities.db'
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.generator = IdentityGenerator()
        self.current_identity = None
        self.encryption_key = None
        
        self._init_database()
        self._load_encryption_key()
    
    def _init_database(self):
        """Инициализация базы данных"""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS identities (
                identity_id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                created_at TEXT,
                last_used TEXT,
                usage_count INTEGER DEFAULT 0,
                active BOOLEAN DEFAULT 1,
                compromised BOOLEAN DEFAULT 0
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS identity_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_id TEXT,
                action TEXT,
                timestamp TEXT,
                details TEXT,
                FOREIGN KEY (identity_id) REFERENCES identities(identity_id)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def _load_encryption_key(self):
        """Загрузка или генерация ключа шифрования"""
        key_file = self.db_path.parent / '.identity_key'
        
        if key_file.exists():
            self.encryption_key = key_file.read_bytes()
        else:
            self.encryption_key = Fernet.generate_key()
            key_file.write_bytes(self.encryption_key)
            key_file.chmod(0o600)
    
    def _encrypt_data(self, data: str) -> str:
        """Шифрование данных"""
        f = Fernet(self.encryption_key)
        encrypted = f.encrypt(data.encode())
        return base64.b64encode(encrypted).decode()
    
    def _decrypt_data(self, encrypted_data: str) -> str:
        """Расшифровка данных"""
        f = Fernet(self.encryption_key)
        encrypted = base64.b64decode(encrypted_data)
        decrypted = f.decrypt(encrypted)
        return decrypted.decode()
    
    def create_identity(self, locale: str = 'ru', profile_type: str = 'standard',
                       custom_data: Dict = None) -> DigitalIdentity:
        """Создание новой личности"""
        # Генерация базовой личности
        identity = self.generator.generate_identity(locale, profile_type)
        
        # Добавление пользовательских данных
        if custom_data:
            for key, value in custom_data.items():
                if hasattr(identity, key):
                    setattr(identity, key, value)
        
        # Сохранение в БД
        self.save_identity(identity)
        
        # Логирование
        self._log_action(identity.identity_id, 'created', {
            'locale': locale,
            'profile_type': profile_type
        })
        
        logger.info(f"Создана личность: {identity.name} ({identity.identity_id})")
        
        return identity
    
    def save_identity(self, identity: DigitalIdentity) -> bool:
        """Сохранение личности в БД"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            # Сериализация и шифрование
            identity_dict = asdict(identity)
            # Преобразование datetime в строки
            identity_dict['created_at'] = identity.created_at.isoformat()
            if identity.last_used:
                identity_dict['last_used'] = identity.last_used.isoformat()
            
            encrypted_data = self._encrypt_data(json.dumps(identity_dict))
            
            cursor.execute("""
                INSERT OR REPLACE INTO identities 
                (identity_id, data, created_at, last_used, usage_count, active, compromised)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                identity.identity_id,
                encrypted_data,
                identity.created_at.isoformat(),
                identity.last_used.isoformat() if identity.last_used else None,
                identity.usage_count,
                identity.active,
                identity.compromised
            ))
            
            conn.commit()
            conn.close()
            
            return True
            
        except Exception as e:
            logger.error(f"Ошибка сохранения личности: {e}")
            return False
    
    def load_identity(self, identity_id: str) -> Optional[DigitalIdentity]:
        """Загрузка личности из БД"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT data FROM identities WHERE identity_id = ?",
                (identity_id,)
            )
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                # Расшифровка и десериализация
                decrypted_data = self._decrypt_data(result[0])
                identity_dict = json.loads(decrypted_data)
                
                # Преобразование строк в datetime
                identity_dict['created_at'] = datetime.fromisoformat(identity_dict['created_at'])
                if identity_dict.get('last_used'):
                    identity_dict['last_used'] = datetime.fromisoformat(identity_dict['last_used'])
                
                return DigitalIdentity(**identity_dict)
            
            return None
            
        except Exception as e:
            logger.error(f"Ошибка загрузки личности: {e}")
            return None
    
    def list_identities(self, active_only: bool = True) -> List[Dict]:
        """Список всех личностей"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            if active_only:
                cursor.execute("""
                    SELECT identity_id, created_at, last_used, usage_count, active, compromised
                    FROM identities WHERE active = 1
                """)
            else:
                cursor.execute("""
                    SELECT identity_id, created_at, last_used, usage_count, active, compromised
                    FROM identities
                """)
            
            identities = []
            for row in cursor.fetchall():
                # Загружаем полные данные для получения имени
                identity = self.load_identity(row[0])
                if identity:
                    identities.append({
                        'id': row[0],
                        'name': identity.name,
                        'created': row[1],
                        'last_used': row[2],
                        'usage_count': row[3],
                        'active': bool(row[4]),
                        'compromised': bool(row[5])
                    })
            
            conn.close()
            return identities
            
        except Exception as e:
            logger.error(f"Ошибка получения списка личностей: {e}")
            return []
    
    def activate_identity(self, identity_id: str) -> bool:
        """Активация личности"""
        identity = self.load_identity(identity_id)
        
        if not identity:
            logger.error(f"Личность не найдена: {identity_id}")
            return False
        
        if identity.compromised:
            logger.warning(f"Личность скомпрометирована: {identity_id}")
            return False
        
        # Деактивация текущей личности
        if self.current_identity:
            self.deactivate_identity()
        
        # Применение параметров личности
        self._apply_identity(identity)
        
        # Обновление статистики
        identity.usage_count += 1
        identity.last_used = datetime.now()
        self.save_identity(identity)
        
        self.current_identity = identity
        
        # Логирование
        self._log_action(identity_id, 'activated', {
            'usage_count': identity.usage_count
        })
        
        logger.info(f"Активирована личность: {identity.name}")
        
        return True
    
    def deactivate_identity(self):
        """Деактивация текущей личности"""
        if not self.current_identity:
            return
        
        # Сброс параметров
        self._reset_identity()
        
        # Логирование
        self._log_action(self.current_identity.identity_id, 'deactivated', {})
        
        logger.info(f"Деактивирована личность: {self.current_identity.name}")
        
        self.current_identity = None
    
    def _apply_identity(self, identity: DigitalIdentity):
        """Применение параметров личности к системе"""
        try:
            # Смена MAC адреса
            if identity.mac_address:
                self._change_mac_address(identity.mac_address)
            
            # Смена hostname
            if identity.hostname:
                self._change_hostname(identity.hostname)
            
            # Установка timezone
            if identity.timezone:
                self._set_timezone(identity.timezone)
            
            # Настройка браузера
            if identity.user_agent:
                self._configure_browser(identity)
            
        except Exception as e:
            logger.error(f"Ошибка применения личности: {e}")
    
    def _reset_identity(self):
        """Сброс параметров личности"""
        try:
            # Генерация случайного MAC
            random_mac = self.generator._generate_mac_address()
            self._change_mac_address(random_mac)
            
            # Сброс hostname
            self._change_hostname(f"PC-{random.randint(1000, 9999)}")
            
        except Exception as e:
            logger.error(f"Ошибка сброса личности: {e}")
    
    def _change_mac_address(self, mac: str, interface: str = 'eth0'):
        """Смена MAC адреса"""
        try:
            commands = [
                ['ip', 'link', 'set', interface, 'down'],
                ['ip', 'link', 'set', interface, 'address', mac],
                ['ip', 'link', 'set', interface, 'up']
            ]
            
            for cmd in commands:
                subprocess.run(cmd, capture_output=True, check=True)
            
            logger.info(f"MAC адрес изменен на {mac}")
            
        except subprocess.CalledProcessError as e:
            logger.error(f"Ошибка смены MAC: {e}")
    
    def _change_hostname(self, hostname: str):
        """Смена hostname"""
        try:
            # Временное изменение
            subprocess.run(['hostname', hostname], capture_output=True, check=True)
            
            # Постоянное изменение
            with open('/etc/hostname', 'w') as f:
                f.write(hostname + '\n')
            
            # Обновление /etc/hosts
            with open('/etc/hosts', 'r') as f:
                lines = f.readlines()
            
            with open('/etc/hosts', 'w') as f:
                for line in lines:
                    if '127.0.1.1' in line:
                        f.write(f"127.0.1.1\t{hostname}\n")
                    else:
                        f.write(line)
            
            logger.info(f"Hostname изменен на {hostname}")
            
        except Exception as e:
            logger.error(f"Ошибка смены hostname: {e}")
    
    def _set_timezone(self, timezone: str):
        """Установка timezone"""
        try:
            subprocess.run(['timedatectl', 'set-timezone', timezone],
                         capture_output=True, check=True)
            logger.info(f"Timezone установлен: {timezone}")
            
        except subprocess.CalledProcessError as e:
            logger.error(f"Ошибка установки timezone: {e}")
    
    def _configure_browser(self, identity: DigitalIdentity):
        """Настройка браузера под личность"""
        # Создание профиля Firefox
        firefox_profile = {
            'general.useragent.override': identity.user_agent,
            'intl.accept_languages': identity.language,
            'geo.enabled': False,
            'media.peerconnection.enabled': False,
            'network.dns.disablePrefetch': True,
            'privacy.trackingprotection.enabled': True
        }
        
        # Сохранение профиля
        profile_path = Path.home() / f'.mozilla/firefox/{identity.browser_profile}'
        profile_path.mkdir(parents=True, exist_ok=True)
        
        prefs_file = profile_path / 'prefs.js'
        with open(prefs_file, 'w') as f:
            for key, value in firefox_profile.items():
                if isinstance(value, bool):
                    value = str(value).lower()
                elif isinstance(value, str):
                    value = f'"{value}"'
                f.write(f'user_pref("{key}", {value});\n')
    
    def mark_compromised(self, identity_id: str, reason: str = "") -> bool:
        """Пометка личности как скомпрометированной"""
        identity = self.load_identity(identity_id)
        
        if not identity:
            return False
        
        identity.compromised = True
        identity.active = False
        self.save_identity(identity)
        
        # Логирование
        self._log_action(identity_id, 'compromised', {'reason': reason})
        
        logger.warning(f"Личность помечена как скомпрометированная: {identity.name}")
        
        return True
    
    def delete_identity(self, identity_id: str) -> bool:
        """Удаление личности"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("DELETE FROM identities WHERE identity_id = ?", (identity_id,))
            cursor.execute("DELETE FROM identity_logs WHERE identity_id = ?", (identity_id,))
            
            conn.commit()
            conn.close()
            
            # Логирование
            self._log_action(identity_id, 'deleted', {})
            
            logger.info(f"Личность удалена: {identity_id}")
            
            return True
            
        except Exception as e:
            logger.error(f"Ошибка удаления личности: {e}")
            return False
    
    def export_identity(self, identity_id: str, export_path: str,
                       include_logs: bool = False) -> bool:
        """Экспорт личности"""
        try:
            identity = self.load_identity(identity_id)
            
            if not identity:
                return False
            
            export_data = {
                'identity': asdict(identity),
                'exported_at': datetime.now().isoformat(),
                'version': '1.0'
            }
            
            # Преобразование datetime
            export_data['identity']['created_at'] = identity.created_at.isoformat()
            if identity.last_used:
                export_data['identity']['last_used'] = identity.last_used.isoformat()
            
            # Добавление логов
            if include_logs:
                export_data['logs'] = self._get_identity_logs(identity_id)
            
            # Сохранение
            with open(export_path, 'w') as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)
            
            logger.info(f"Личность экспортирована: {export_path}")
            
            return True
            
        except Exception as e:
            logger.error(f"Ошибка экспорта личности: {e}")
            return False
    
    def import_identity(self, import_path: str) -> Optional[str]:
        """Импорт личности"""
        try:
            with open(import_path, 'r') as f:
                import_data = json.load(f)
            
            identity_dict = import_data['identity']
            
            # Преобразование datetime
            identity_dict['created_at'] = datetime.fromisoformat(identity_dict['created_at'])
            if identity_dict.get('last_used'):
                identity_dict['last_used'] = datetime.fromisoformat(identity_dict['last_used'])
            
            # Генерация нового ID
            old_id = identity_dict['identity_id']
            identity_dict['identity_id'] = str(uuid.uuid4())[:8]
            
            # Создание личности
            identity = DigitalIdentity(**identity_dict)
            
            # Сохранение
            self.save_identity(identity)
            
            # Логирование
            self._log_action(identity.identity_id, 'imported', {
                'original_id': old_id,
                'source': import_path
            })
            
            logger.info(f"Личность импортирована: {identity.name}")
            
            return identity.identity_id
            
        except Exception as e:
            logger.error(f"Ошибка импорта личности: {e}")
            return None
    
    def _log_action(self, identity_id: str, action: str, details: Dict):
        """Логирование действий с личностью"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO identity_logs (identity_id, action, timestamp, details)
                VALUES (?, ?, ?, ?)
            """, (
                identity_id,
                action,
                datetime.now().isoformat(),
                json.dumps(details)
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Ошибка логирования: {e}")
    
    def _get_identity_logs(self, identity_id: str) -> List[Dict]:
        """Получение логов личности"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT action, timestamp, details
                FROM identity_logs
                WHERE identity_id = ?
                ORDER BY timestamp DESC
            """, (identity_id,))
            
            logs = []
            for row in cursor.fetchall():
                logs.append({
                    'action': row[0],
                    'timestamp': row[1],
                    'details': json.loads(row[2]) if row[2] else {}
                })
            
            conn.close()
            return logs
            
        except Exception as e:
            logger.error(f"Ошибка получения логов: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """Получение статистики"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            # Общее количество
            cursor.execute("SELECT COUNT(*) FROM identities")
            total = cursor.fetchone()[0]
            
            # Активные
            cursor.execute("SELECT COUNT(*) FROM identities WHERE active = 1")
            active = cursor.fetchone()[0]
            
            # Скомпрометированные
            cursor.execute("SELECT COUNT(*) FROM identities WHERE compromised = 1")
            compromised = cursor.fetchone()[0]
            
            # Самые используемые
            cursor.execute("""
                SELECT identity_id, usage_count
                FROM identities
                ORDER BY usage_count DESC
                LIMIT 5
            """)
            
            most_used = []
            for row in cursor.fetchall():
                identity = self.load_identity(row[0])
                if identity:
                    most_used.append({
                        'name': identity.name,
                        'usage_count': row[1]
                    })
            
            conn.close()
            
            return {
                'total': total,
                'active': active,
                'compromised': compromised,
                'most_used': most_used,
                'current': self.current_identity.name if self.current_identity else None
            }
            
        except Exception as e:
            logger.error(f"Ошибка получения статистики: {e}")
            return {}


# CLI интерфейс
def main():
    """CLI для управления личностями"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AnonShield Identity Manager')
    subparsers = parser.add_subparsers(dest='command', help='Команды')
    
    # Создание личности
    create_parser = subparsers.add_parser('create', help='Создать новую личность')
    create_parser.add_argument('--locale', default='ru', choices=['ru', 'en'],
                              help='Локаль для генерации')
    create_parser.add_argument('--type', default='standard',
                              choices=['standard', 'advanced'],
                              help='Тип профиля')
    
    # Список личностей
    list_parser = subparsers.add_parser('list', help='Список личностей')
    list_parser.add_argument('--all', action='store_true',
                             help='Показать все, включая неактивные')
    
    # Активация личности
    activate_parser = subparsers.add_parser('activate', help='Активировать личность')
    activate_parser.add_argument('identity_id', help='ID личности')
    
    # Экспорт личности
    export_parser = subparsers.add_parser('export', help='Экспорт личности')
    export_parser.add_argument('identity_id', help='ID личности')
    export_parser.add_argument('output', help='Путь для экспорта')
    export_parser.add_argument('--logs', action='store_true',
                               help='Включить логи')
    
    # Импорт личности
    import_parser = subparsers.add_parser('import', help='Импорт личности')
    import_parser.add_argument('input', help='Путь к файлу')
    
    # Статистика
    stats_parser = subparsers.add_parser('stats', help='Статистика')
    
    args = parser.parse_args()
    
    # Инициализация менеджера
    manager = IdentityManager()
    
    if args.command == 'create':
        identity = manager.create_identity(args.locale, args.type)
        print(f"✓ Создана личность: {identity.name}")
        print(f"  ID: {identity.identity_id}")
        print(f"  Email: {identity.email}")
        print(f"  Username: {identity.username}")
        
    elif args.command == 'list':
        identities = manager.list_identities(not args.all)
        
        if not identities:
            print("Нет доступных личностей")
        else:
            print(f"{'ID':<10} {'Имя':<30} {'Создана':<20} {'Использований':<15} {'Статус':<10}")
            print("-" * 95)
            
            for identity in identities:
                status = "COMPROMISED" if identity['compromised'] else ("ACTIVE" if identity['active'] else "INACTIVE")
                print(f"{identity['id']:<10} {identity['name']:<30} "
                      f"{identity['created'][:19]:<20} {identity['usage_count']:<15} {status:<10}")
    
    elif args.command == 'activate':
        if manager.activate_identity(args.identity_id):
            print(f"✓ Личность активирована")
        else:
            print(f"✗ Ошибка активации личности")
    
    elif args.command == 'export':
        if manager.export_identity(args.identity_id, args.output, args.logs):
            print(f"✓ Личность экспортирована: {args.output}")
        else:
            print(f"✗ Ошибка экспорта")
    
    elif args.command == 'import':
        identity_id = manager.import_identity(args.input)
        if identity_id:
            print(f"✓ Личность импортирована с ID: {identity_id}")
        else:
            print(f"✗ Ошибка импорта")
    
    elif args.command == 'stats':
        stats = manager.get_statistics()
        print("\n=== СТАТИСТИКА ЛИЧНОСТЕЙ ===")
        print(f"Всего: {stats.get('total', 0)}")
        print(f"Активных: {stats.get('active', 0)}")
        print(f"Скомпрометировано: {stats.get('compromised', 0)}")
        print(f"Текущая: {stats.get('current', 'Нет')}")
        
        if stats.get('most_used'):
            print("\nСамые используемые:")
            for identity in stats['most_used']:
                print(f"  • {identity['name']}: {identity['usage_count']} раз")
    
    else:
        parser.print_help()


if __name__ == "__main__":
    main()