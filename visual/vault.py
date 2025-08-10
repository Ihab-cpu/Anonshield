#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Зашифрованное хранилище для AnonShield
Безопасное хранение конфиденциальных данных
"""

import os
import sys
import json
import base64
import hashlib
import secrets
import shutil
import subprocess
import getpass
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import sqlite3

logger = logging.getLogger(__name__)


@dataclass
class VaultEntry:
    """Запись в хранилище"""
    entry_id: str
    name: str
    category: str
    data: bytes
    metadata: Dict[str, Any]
    created_at: datetime
    modified_at: datetime
    accessed_at: datetime
    encrypted: bool = True
    tags: List[str] = field(default_factory=list)


class CryptoEngine:
    """Криптографический движок"""
    
    ALGORITHMS = {
        'AES256_GCM': {'key_size': 32, 'nonce_size': 12, 'tag_size': 16},
        'ChaCha20_Poly1305': {'key_size': 32, 'nonce_size': 12, 'tag_size': 16},
        'AES256_CBC': {'key_size': 32, 'iv_size': 16},
        'Fernet': {'key_size': 32}
    }
    
    def __init__(self, algorithm: str = 'AES256_GCM'):
        self.algorithm = algorithm
        self.backend = default_backend()
        
    def generate_key(self, password: str, salt: bytes = None, iterations: int = 100000) -> Tuple[bytes, bytes]:
        """Генерация ключа из пароля"""
        if salt is None:
            salt = os.urandom(32)
        
        # Используем Scrypt для более сильной защиты
        kdf = Scrypt(
            salt=salt,
            length=self.ALGORITHMS[self.algorithm]['key_size'],
            n=2**14,  # CPU/memory cost
            r=8,      # Block size
            p=1,      # Parallelization
            backend=self.backend
        )
        
        key = kdf.derive(password.encode())
        return key, salt
    
    def encrypt(self, data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Шифрование данных"""
        if self.algorithm == 'AES256_GCM':
            return self._encrypt_aes_gcm(data, key)
        elif self.algorithm == 'ChaCha20_Poly1305':
            return self._encrypt_chacha20(data, key)
        elif self.algorithm == 'Fernet':
            return self._encrypt_fernet(data, key)
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")
    
    def decrypt(self, ciphertext: bytes, key: bytes, nonce: bytes = None, tag: bytes = None) -> bytes:
        """Расшифровка данных"""
        if self.algorithm == 'AES256_GCM':
            return self._decrypt_aes_gcm(ciphertext, key, nonce, tag)
        elif self.algorithm == 'ChaCha20_Poly1305':
            return self._decrypt_chacha20(ciphertext, key, nonce)
        elif self.algorithm == 'Fernet':
            return self._decrypt_fernet(ciphertext, key)
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")
    
    def _encrypt_aes_gcm(self, data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Шифрование AES-256-GCM"""
        nonce = os.urandom(12)
        cipher = AESGCM(key)
        ciphertext = cipher.encrypt(nonce, data, None)
        
        # Разделяем ciphertext и tag
        tag = ciphertext[-16:]
        ciphertext = ciphertext[:-16]
        
        return ciphertext, nonce, tag
    
    def _decrypt_aes_gcm(self, ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
        """Расшифровка AES-256-GCM"""
        cipher = AESGCM(key)
        plaintext = cipher.decrypt(nonce, ciphertext + tag, None)
        return plaintext
    
    def _encrypt_chacha20(self, data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Шифрование ChaCha20-Poly1305"""
        nonce = os.urandom(12)
        cipher = ChaCha20Poly1305(key)
        ciphertext = cipher.encrypt(nonce, data, None)
        return ciphertext, nonce, None
    
    def _decrypt_chacha20(self, ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
        """Расшифровка ChaCha20-Poly1305"""
        cipher = ChaCha20Poly1305(key)
        plaintext = cipher.decrypt(nonce, ciphertext, None)
        return plaintext
    
    def _encrypt_fernet(self, data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Шифрование Fernet"""
        f = Fernet(base64.urlsafe_b64encode(key))
        ciphertext = f.encrypt(data)
        return ciphertext, None, None
    
    def _decrypt_fernet(self, ciphertext: bytes, key: bytes) -> bytes:
        """Расшифровка Fernet"""
        f = Fernet(base64.urlsafe_b64encode(key))
        plaintext = f.decrypt(ciphertext)
        return plaintext


class SecureVault:
    """Защищенное хранилище"""
    
    def __init__(self, vault_path: str = None, algorithm: str = 'AES256_GCM'):
        self.vault_path = Path(vault_path) if vault_path else Path.home() / '.anonshield/vault'
        self.vault_path.mkdir(parents=True, exist_ok=True)
        
        self.db_path = self.vault_path / 'vault.db'
        self.config_path = self.vault_path / 'vault.conf'
        
        self.crypto = CryptoEngine(algorithm)
        self.master_key = None
        self.salt = None
        self.locked = True
        
        self._init_database()
        self._load_config()
    
    def _init_database(self):
        """Инициализация базы данных"""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vault_entries (
                entry_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT,
                data BLOB NOT NULL,
                nonce BLOB,
                tag BLOB,
                metadata TEXT,
                created_at TEXT,
                modified_at TEXT,
                accessed_at TEXT,
                tags TEXT
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vault_config (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vault_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                entry_id TEXT,
                details TEXT
            )
        """)
        
        conn.commit()
        conn.close()
    
    def _load_config(self):
        """Загрузка конфигурации"""
        self.config = {
            'algorithm': 'AES256_GCM',
            'iterations': 100000,
            'auto_lock_minutes': 10,
            'max_attempts': 3,
            'wipe_on_fail': False,
            'backup_enabled': True,
            'compression_enabled': True
        }
        
        if self.config_path.exists():
            try:
                with open(self.config_path, 'r') as f:
                    loaded_config = json.load(f)
                    self.config.update(loaded_config)
            except:
                pass
    
    def _save_config(self):
        """Сохранение конфигурации"""
        with open(self.config_path, 'w') as f:
            json.dump(self.config, f, indent=2)
    
    def create_vault(self, password: str) -> bool:
        """Создание нового хранилища"""
        try:
            # Генерация мастер-ключа
            self.master_key, self.salt = self.crypto.generate_key(password)
            
            # Сохранение соли
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES (?, ?)",
                ('salt', base64.b64encode(self.salt).decode())
            )
            
            cursor.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES (?, ?)",
                ('algorithm', self.crypto.algorithm)
            )
            
            cursor.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES (?, ?)",
                ('created_at', datetime.now().isoformat())
            )
            
            # Создание тестовой записи для проверки пароля
            test_data = b'VAULT_TEST_ENTRY'
            ciphertext, nonce, tag = self.crypto.encrypt(test_data, self.master_key)
            test_entry = nonce + (tag if tag else b'') + ciphertext
            
            cursor.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES (?, ?)",
                ('test_entry', base64.b64encode(test_entry).decode())
            )
            
            conn.commit()
            conn.close()
            
            self.locked = False
            self._log_action('vault_created', None, {'algorithm': self.crypto.algorithm})
            
            logger.info("Хранилище создано")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка создания хранилища: {e}")
            return False
    
    def unlock(self, password: str) -> bool:
        """Разблокировка хранилища"""
        try:
            # Загрузка соли
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("SELECT value FROM vault_config WHERE key = ?", ('salt',))
            result = cursor.fetchone()
            
            if not result:
                logger.error("Хранилище не инициализировано")
                return False
            
            self.salt = base64.b64decode(result[0])
            
            # Загрузка алгоритма
            cursor.execute("SELECT value FROM vault_config WHERE key = ?", ('algorithm',))
            result = cursor.fetchone()
            if result:
                self.crypto.algorithm = result[0]
            
            conn.close()
            
            # Генерация ключа из пароля
            self.master_key, _ = self.crypto.generate_key(password, self.salt)
            
            # Проверка правильности пароля
            if not self._verify_password():
                self.master_key = None
                self._log_action('unlock_failed', None, {'reason': 'invalid_password'})
                return False
            
            self.locked = False
            self._log_action('vault_unlocked', None, {})
            logger.info("Хранилище разблокировано")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка разблокировки: {e}")
            return False
    
    def lock(self):
        """Блокировка хранилища"""
        self.master_key = None
        self.locked = True
        self._log_action('vault_locked', None, {})
        logger.info("Хранилище заблокировано")
    
    def _verify_password(self) -> bool:
        """Проверка правильности пароля"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("SELECT value FROM vault_config WHERE key = ?", ('test_entry',))
            result = cursor.fetchone()
            conn.close()
            
            if result:
                # Расшифровка тестовой записи
                data = base64.b64decode(result[0])
                
                if self.crypto.algorithm == 'AES256_GCM':
                    nonce = data[:12]
                    tag = data[12:28]
                    ciphertext = data[28:]
                    plaintext = self.crypto.decrypt(ciphertext, self.master_key, nonce, tag)
                elif self.crypto.algorithm == 'ChaCha20_Poly1305':
                    nonce = data[:12]
                    ciphertext = data[12:]
                    plaintext = self.crypto.decrypt(ciphertext, self.master_key, nonce)
                else:  # Fernet
                    plaintext = self.crypto.decrypt(data, self.master_key)
                
                return plaintext == b'VAULT_TEST_ENTRY'
            
            return False
            
        except Exception as e:
            logger.error(f"Ошибка верификации: {e}")
            return False
    
    def add_entry(self, name: str, data: Any, category: str = 'general', 
                  tags: List[str] = None) -> Optional[str]:
        """Добавление записи в хранилище"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return None
        
        try:
            # Генерация ID
            entry_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
            
            # Сериализация данных
            if isinstance(data, str):
                data_bytes = data.encode()
            elif isinstance(data, dict):
                data_bytes = json.dumps(data).encode()
            elif isinstance(data, bytes):
                data_bytes = data
            else:
                data_bytes = str(data).encode()
            
            # Сжатие если включено
            if self.config.get('compression_enabled'):
                import zlib
                data_bytes = zlib.compress(data_bytes)
            
            # Шифрование
            ciphertext, nonce, tag = self.crypto.encrypt(data_bytes, self.master_key)
            
            # Метаданные
            metadata = {
                'size': len(data_bytes),
                'type': type(data).__name__,
                'compressed': self.config.get('compression_enabled')
            }
            
            # Сохранение в БД
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO vault_entries 
                (entry_id, name, category, data, nonce, tag, metadata, 
                 created_at, modified_at, accessed_at, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                entry_id,
                name,
                category,
                ciphertext,
                nonce,
                tag if tag else b'',
                json.dumps(metadata),
                datetime.now().isoformat(),
                datetime.now().isoformat(),
                datetime.now().isoformat(),
                json.dumps(tags or [])
            ))
            
            conn.commit()
            conn.close()
            
            self._log_action('entry_added', entry_id, {'name': name, 'category': category})
            logger.info(f"Запись добавлена: {name}")
            return entry_id
            
        except Exception as e:
            logger.error(f"Ошибка добавления записи: {e}")
            return None
    
    def get_entry(self, entry_id: str = None, name: str = None) -> Optional[Any]:
        """Получение записи из хранилища"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return None
        
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            if entry_id:
                cursor.execute(
                    "SELECT data, nonce, tag, metadata FROM vault_entries WHERE entry_id = ?",
                    (entry_id,)
                )
            elif name:
                cursor.execute(
                    "SELECT data, nonce, tag, metadata FROM vault_entries WHERE name = ?",
                    (name,)
                )
            else:
                return None
            
            result = cursor.fetchone()
            
            if not result:
                return None
            
            ciphertext, nonce, tag, metadata_str = result
            metadata = json.loads(metadata_str)
            
            # Расшифровка
            plaintext = self.crypto.decrypt(ciphertext, self.master_key, nonce, tag if tag else None)
            
            # Распаковка если сжато
            if metadata.get('compressed'):
                import zlib
                plaintext = zlib.decompress(plaintext)
            
            # Обновление времени доступа
            cursor.execute(
                "UPDATE vault_entries SET accessed_at = ? WHERE entry_id = ? OR name = ?",
                (datetime.now().isoformat(), entry_id or '', name or '')
            )
            
            conn.commit()
            conn.close()
            
            self._log_action('entry_accessed', entry_id or name, {})
            
            # Десериализация
            if metadata.get('type') == 'dict':
                return json.loads(plaintext.decode())
            elif metadata.get('type') == 'str':
                return plaintext.decode()
            else:
                return plaintext
            
        except Exception as e:
            logger.error(f"Ошибка получения записи: {e}")
            return None
    
    def update_entry(self, entry_id: str, data: Any) -> bool:
        """Обновление записи"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return False
        
        try:
            # Получение старой записи для сохранения метаданных
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT name, category, tags FROM vault_entries WHERE entry_id = ?",
                (entry_id,)
            )
            result = cursor.fetchone()
            
            if not result:
                conn.close()
                return False
            
            name, category, tags_str = result
            tags = json.loads(tags_str)
            
            # Удаление старой записи
            cursor.execute("DELETE FROM vault_entries WHERE entry_id = ?", (entry_id,))
            conn.commit()
            conn.close()
            
            # Добавление новой версии
            new_id = self.add_entry(name, data, category, tags)
            
            self._log_action('entry_updated', entry_id, {'new_id': new_id})
            
            return new_id is not None
            
        except Exception as e:
            logger.error(f"Ошибка обновления записи: {e}")
            return False
    
    def list_entries(self, category: str = None) -> List[Dict]:
        """Список записей в хранилище"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return []
        
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            if category:
                cursor.execute("""
                    SELECT entry_id, name, category, metadata, created_at, modified_at, tags
                    FROM vault_entries WHERE category = ?
                """, (category,))
            else:
                cursor.execute("""
                    SELECT entry_id, name, category, metadata, created_at, modified_at, tags
                    FROM vault_entries
                """)
            
            entries = []
            for row in cursor.fetchall():
                entries.append({
                    'id': row[0],
                    'name': row[1],
                    'category': row[2],
                    'metadata': json.loads(row[3]),
                    'created': row[4],
                    'modified': row[5],
                    'tags': json.loads(row[6])
                })
            
            conn.close()
            return entries
            
        except Exception as e:
            logger.error(f"Ошибка получения списка: {e}")
            return []
    
    def delete_entry(self, entry_id: str = None, name: str = None) -> bool:
        """Удаление записи из хранилища"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return False
        
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            if entry_id:
                cursor.execute("DELETE FROM vault_entries WHERE entry_id = ?", (entry_id,))
            elif name:
                cursor.execute("DELETE FROM vault_entries WHERE name = ?", (name,))
            else:
                return False
            
            conn.commit()
            conn.close()
            
            self._log_action('entry_deleted', entry_id or name, {})
            logger.info(f"Запись удалена: {entry_id or name}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка удаления записи: {e}")
            return False
    
    def search_entries(self, query: str, fields: List[str] = None) -> List[Dict]:
        """Поиск записей"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return []
        
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            # Поиск по имени и тегам
            cursor.execute("""
                SELECT entry_id, name, category, metadata, created_at, modified_at, tags
                FROM vault_entries 
                WHERE name LIKE ? OR tags LIKE ?
            """, (f"%{query}%", f"%{query}%"))
            
            entries = []
            for row in cursor.fetchall():
                entries.append({
                    'id': row[0],
                    'name': row[1],
                    'category': row[2],
                    'metadata': json.loads(row[3]),
                    'created': row[4],
                    'modified': row[5],
                    'tags': json.loads(row[6])
                })
            
            conn.close()
            return entries
            
        except Exception as e:
            logger.error(f"Ошибка поиска: {e}")
            return []
    
    def export_vault(self, export_path: str, password: str = None) -> bool:
        """Экспорт хранилища"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return False
        
        try:
            # Сбор всех данных
            export_data = {
                'version': '1.0',
                'created': datetime.now().isoformat(),
                'algorithm': self.crypto.algorithm,
                'entries': []
            }
            
            entries = self.list_entries()
            for entry_info in entries:
                entry_data = self.get_entry(entry_id=entry_info['id'])
                export_data['entries'].append({
                    'info': entry_info,
                    'data': base64.b64encode(entry_data).decode() if isinstance(entry_data, bytes) else entry_data
                })
            
            # Шифрование экспорта если указан пароль
            if password:
                export_json = json.dumps(export_data).encode()
                key, salt = self.crypto.generate_key(password)
                ciphertext, nonce, tag = self.crypto.encrypt(export_json, key)
                
                export_encrypted = {
                    'encrypted': True,
                    'salt': base64.b64encode(salt).decode(),
                    'nonce': base64.b64encode(nonce).decode() if nonce else None,
                    'tag': base64.b64encode(tag).decode() if tag else None,
                    'data': base64.b64encode(ciphertext).decode()
                }
                
                with open(export_path, 'w') as f:
                    json.dump(export_encrypted, f, indent=2)
            else:
                with open(export_path, 'w') as f:
                    json.dump(export_data, f, indent=2)
            
            self._log_action('vault_exported', None, {'path': export_path, 'encrypted': bool(password)})
            logger.info(f"Хранилище экспортировано: {export_path}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка экспорта: {e}")
            return False
    
    def import_vault(self, import_path: str, password: str = None) -> bool:
        """Импорт хранилища"""
        if self.locked:
            logger.error("Хранилище заблокировано")
            return False
        
        try:
            with open(import_path, 'r') as f:
                import_data = json.load(f)
            
            # Расшифровка если зашифровано
            if import_data.get('encrypted'):
                if not password:
                    logger.error("Требуется пароль для расшифровки")
                    return False
                
                salt = base64.b64decode(import_data['salt'])
                nonce = base64.b64decode(import_data['nonce']) if import_data['nonce'] else None
                tag = base64.b64decode(import_data['tag']) if import_data['tag'] else None
                ciphertext = base64.b64decode(import_data['data'])
                
                key, _ = self.crypto.generate_key(password, salt)
                plaintext = self.crypto.decrypt(ciphertext, key, nonce, tag)
                
                import_data = json.loads(plaintext.decode())
            
            # Импорт записей
            imported_count = 0
            for entry in import_data['entries']:
                entry_info = entry['info']
                entry_data = entry['data']
                
                if isinstance(entry_data, str) and entry_info['metadata'].get('type') == 'bytes':
                    entry_data = base64.b64decode(entry_data)
                
                if self.add_entry(
                    name=entry_info['name'],
                    data=entry_data,
                    category=entry_info['category'],
                    tags=entry_info['tags']
                ):
                    imported_count += 1
            
            self._log_action('vault_imported', None, {'path': import_path, 'entries': imported_count})
            logger.info(f"Импортировано записей: {imported_count}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка импорта: {e}")
            return False
    
    def backup_vault(self, backup_dir: str = None) -> str:
        """Создание резервной копии"""
        if not backup_dir:
            backup_dir = self.vault_path / 'backups'
        
        Path(backup_dir).mkdir(parents=True, exist_ok=True)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_file = Path(backup_dir) / f"vault_backup_{timestamp}.db"
        
        try:
            shutil.copy2(self.db_path, backup_file)
            self._log_action('backup_created', None, {'path': str(backup_file)})
            logger.info(f"Резервная копия создана: {backup_file}")
            return str(backup_file)
        except Exception as e:
            logger.error(f"Ошибка создания резервной копии: {e}")
            return ""
    
    def restore_vault(self, backup_path: str) -> bool:
        """Восстановление из резервной копии"""
        try:
            if not Path(backup_path).exists():
                logger.error(f"Файл резервной копии не найден: {backup_path}")
                return False
            
            # Создание резервной копии текущего состояния
            current_backup = self.backup_vault()
            
            # Восстановление
            shutil.copy2(backup_path, self.db_path)
            
            self._log_action('vault_restored', None, {'from': backup_path, 'backup': current_backup})
            logger.info(f"Хранилище восстановлено из: {backup_path}")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка восстановления: {e}")
            return False
    
    def wipe_vault(self, confirm: str = None) -> bool:
        """Полное уничтожение хранилища"""
        if confirm != "DELETE_EVERYTHING":
            logger.warning("Требуется подтверждение: confirm='DELETE_EVERYTHING'")
            return False
        
        try:
            # Перезапись файлов случайными данными
            for file_path in self.vault_path.glob('*'):
                if file_path.is_file():
                    size = file_path.stat().st_size
                    
                    # Многократная перезапись
                    for _ in range(3):
                        with open(file_path, 'wb') as f:
                            f.write(os.urandom(size))
                    
                    # Удаление
                    file_path.unlink()
            
            # Удаление директории
            shutil.rmtree(self.vault_path)
            
            logger.info("Хранилище полностью уничтожено")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка уничтожения хранилища: {e}")
            return False
    
    def change_password(self, old_password: str, new_password: str) -> bool:
        """Изменение пароля хранилища"""
        try:
            # Проверка старого пароля
            if not self.unlock(old_password):
                logger.error("Неверный старый пароль")
                return False
            
            # Генерация нового ключа
            new_key, new_salt = self.crypto.generate_key(new_password)
            
            # Перешифровка всех записей
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("SELECT entry_id, data, nonce, tag FROM vault_entries")
            entries = cursor.fetchall()
            
            for entry_id, ciphertext, nonce, tag in entries:
                # Расшифровка старым ключом
                plaintext = self.crypto.decrypt(ciphertext, self.master_key, nonce, tag if tag else None)
                
                # Шифрование новым ключом
                new_ciphertext, new_nonce, new_tag = self.crypto.encrypt(plaintext, new_key)
                
                # Обновление в БД
                cursor.execute("""
                    UPDATE vault_entries 
                    SET data = ?, nonce = ?, tag = ?
                    WHERE entry_id = ?
                """, (new_ciphertext, new_nonce, new_tag if new_tag else b'', entry_id))
            
            # Обновление тестовой записи
            test_data = b'VAULT_TEST_ENTRY'
            test_ciphertext, test_nonce, test_tag = self.crypto.encrypt(test_data, new_key)
            test_entry = test_nonce + (test_tag if test_tag else b'') + test_ciphertext
            
            cursor.execute(
                "UPDATE vault_config SET value = ? WHERE key = ?",
                (base64.b64encode(test_entry).decode(), 'test_entry')
            )
            
            # Обновление соли
            cursor.execute(
                "UPDATE vault_config SET value = ? WHERE key = ?",
                (base64.b64encode(new_salt).decode(), 'salt')
            )
            
            conn.commit()
            conn.close()
            
            # Обновление текущего ключа
            self.master_key = new_key
            self.salt = new_salt
            
            self._log_action('password_changed', None, {})
            logger.info("Пароль успешно изменен")
            return True
            
        except Exception as e:
            logger.error(f"Ошибка изменения пароля: {e}")
            return False
    
    def _log_action(self, action: str, entry_id: Optional[str], details: Dict):
        """Логирование действий"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO vault_logs (timestamp, action, entry_id, details)
                VALUES (?, ?, ?, ?)
            """, (
                datetime.now().isoformat(),
                action,
                entry_id,
                json.dumps(details)
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Ошибка логирования: {e}")
    
    def get_logs(self, limit: int = 100) -> List[Dict]:
        """Получение логов"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT timestamp, action, entry_id, details
                FROM vault_logs
                ORDER BY log_id DESC
                LIMIT ?
            """, (limit,))
            
            logs = []
            for row in cursor.fetchall():
                logs.append({
                    'timestamp': row[0],
                    'action': row[1],
                    'entry_id': row[2],
                    'details': json.loads(row[3]) if row[3] else {}
                })
            
            conn.close()
            return logs
            
        except Exception as e:
            logger.error(f"Ошибка получения логов: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """Получение статистики хранилища"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            # Общее количество записей
            cursor.execute("SELECT COUNT(*) FROM vault_entries")
            total_entries = cursor.fetchone()[0]
            
            # По категориям
            cursor.execute("""
                SELECT category, COUNT(*) 
                FROM vault_entries 
                GROUP BY category
            """)
            categories = dict(cursor.fetchall())
            
            # Размер хранилища
            vault_size = self.db_path.stat().st_size if self.db_path.exists() else 0
            
            # Последние действия
            cursor.execute("""
                SELECT action, COUNT(*) 
                FROM vault_logs 
                GROUP BY action
            """)
            actions = dict(cursor.fetchall())
            
            conn.close()
            
            return {
                'total_entries': total_entries,
                'categories': categories,
                'vault_size': vault_size,
                'actions': actions,
                'locked': self.locked,
                'algorithm': self.crypto.algorithm
            }
            
        except Exception as e:
            logger.error(f"Ошибка получения статистики: {e}")
            return {}


# CLI интерфейс
def main():
    """CLI для управления хранилищем"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AnonShield Secure Vault')
    subparsers = parser.add_subparsers(dest='command', help='Команды')
    
    # Создание хранилища
    create_parser = subparsers.add_parser('create', help='Создать новое хранилище')
    
    # Разблокировка
    unlock_parser = subparsers.add_parser('unlock', help='Разблокировать хранилище')
    
    # Добавление записи
    add_parser = subparsers.add_parser('add', help='Добавить запись')
    add_parser.add_argument('name', help='Имя записи')
    add_parser.add_argument('--data', help='Данные')
    add_parser.add_argument('--file', help='Файл с данными')
    add_parser.add_argument('--category', default='general', help='Категория')
    add_parser.add_argument('--tags', nargs='+', help='Теги')
    
    # Получение записи
    get_parser = subparsers.add_parser('get', help='Получить запись')
    get_parser.add_argument('name', help='Имя записи')
    
    # Список записей
    list_parser = subparsers.add_parser('list', help='Список записей')
    list_parser.add_argument('--category', help='Фильтр по категории')
    
    # Удаление записи
    delete_parser = subparsers.add_parser('delete', help='Удалить запись')
    delete_parser.add_argument('name', help='Имя записи')
    
    # Поиск
    search_parser = subparsers.add_parser('search', help='Поиск записей')
    search_parser.add_argument('query', help='Поисковый запрос')
    
    # Экспорт
    export_parser = subparsers.add_parser('export', help='Экспорт хранилища')
    export_parser.add_argument('path', help='Путь для экспорта')
    export_parser.add_argument('--encrypt', action='store_true', help='Зашифровать экспорт')
    
    # Импорт
    import_parser = subparsers.add_parser('import', help='Импорт хранилища')
    import_parser.add_argument('path', help='Путь к файлу')
    
    # Резервная копия
    backup_parser = subparsers.add_parser('backup', help='Создать резервную копию')
    
    # Статистика
    stats_parser = subparsers.add_parser('stats', help='Статистика хранилища')
    
    # Смена пароля
    passwd_parser = subparsers.add_parser('passwd', help='Изменить пароль')
    
    args = parser.parse_args()
    
    # Инициализация хранилища
    vault = SecureVault()
    
    if args.command == 'create':
        password = getpass.getpass("Введите пароль для нового хранилища: ")
        confirm = getpass.getpass("Подтвердите пароль: ")
        
        if password != confirm:
            print("Пароли не совпадают")
            return
        
        if vault.create_vault(password):
            print("✓ Хранилище создано")
        else:
            print("✗ Ошибка создания хранилища")
    
    elif args.command == 'unlock':
        password = getpass.getpass("Введите пароль: ")
        if vault.unlock(password):
            print("✓ Хранилище разблокировано")
        else:
            print("✗ Неверный пароль")
    
    elif args.command == 'add':
        password = getpass.getpass("Пароль: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        if args.file:
            with open(args.file, 'rb') as f:
                data = f.read()
        else:
            data = args.data or input("Введите данные: ")
        
        entry_id = vault.add_entry(args.name, data, args.category, args.tags)
        if entry_id:
            print(f"✓ Запись добавлена с ID: {entry_id}")
        else:
            print("✗ Ошибка добавления записи")
    
    elif args.command == 'get':
        password = getpass.getpass("Пароль: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        data = vault.get_entry(name=args.name)
        if data:
            print(f"Данные: {data}")
        else:
            print("✗ Запись не найдена")
    
    elif args.command == 'list':
        password = getpass.getpass("Пароль: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        entries = vault.list_entries(args.category)
        
        if not entries:
            print("Хранилище пусто")
        else:
            print(f"{'ID':<20} {'Имя':<30} {'Категория':<15} {'Создано':<20}")
            print("-" * 85)
            
            for entry in entries:
                print(f"{entry['id']:<20} {entry['name']:<30} "
                      f"{entry['category']:<15} {entry['created'][:19]:<20}")
    
    elif args.command == 'delete':
        password = getpass.getpass("Пароль: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        if vault.delete_entry(name=args.name):
            print(f"✓ Запись '{args.name}' удалена")
        else:
            print("✗ Ошибка удаления")
    
    elif args.command == 'search':
        password = getpass.getpass("Пароль: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        results = vault.search_entries(args.query)
        
        if not results:
            print("Ничего не найдено")
        else:
            print(f"Найдено записей: {len(results)}")
            for entry in results:
                print(f"  • {entry['name']} ({entry['category']})")
    
    elif args.command == 'export':
        password = getpass.getpass("Пароль хранилища: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        export_password = None
        if args.encrypt:
            export_password = getpass.getpass("Пароль для шифрования экспорта: ")
        
        if vault.export_vault(args.path, export_password):
            print(f"✓ Хранилище экспортировано: {args.path}")
        else:
            print("✗ Ошибка экспорта")
    
    elif args.command == 'import':
        password = getpass.getpass("Пароль хранилища: ")
        if not vault.unlock(password):
            print("✗ Неверный пароль")
            return
        
        import_password = getpass.getpass("Пароль импортируемого файла (Enter если не зашифрован): ")
        import_password = import_password if import_password else None
        
        if vault.import_vault(args.path, import_password):
            print(f"✓ Данные импортированы из: {args.path}")
        else:
            print("✗ Ошибка импорта")
    
    elif args.command == 'backup':
        backup_path = vault.backup_vault()
        if backup_path:
            print(f"✓ Резервная копия создана: {backup_path}")
        else:
            print("✗ Ошибка создания резервной копии")
    
    elif args.command == 'stats':
        stats = vault.get_statistics()
        
        print("\n=== СТАТИСТИКА ХРАНИЛИЩА ===")
        print(f"Всего записей: {stats.get('total_entries', 0)}")
        print(f"Размер: {stats.get('vault_size', 0) / 1024:.2f} KB")
        print(f"Алгоритм: {stats.get('algorithm', 'N/A')}")
        print(f"Статус: {'Заблокировано' if stats.get('locked') else 'Разблокировано'}")
        
        if stats.get('categories'):
            print("\nКатегории:")
            for cat, count in stats['categories'].items():
                print(f"  • {cat}: {count}")
    
    elif args.command == 'passwd':
        old_password = getpass.getpass("Текущий пароль: ")
        new_password = getpass.getpass("Новый пароль: ")
        confirm = getpass.getpass("Подтвердите новый пароль: ")
        
        if new_password != confirm:
            print("Пароли не совпадают")
            return
        
        if vault.change_password(old_password, new_password):
            print("✓ Пароль успешно изменен")
        else:
            print("✗ Ошибка изменения пароля")
    
    else:
        parser.print_help()


if __name__ == "__main__":
    main()