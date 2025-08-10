#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ============================================
# monitor/ai_monitor.py - AI мониторинг угроз
# ============================================

import time
import json
import threading
import logging
from typing import Dict, List, Any
from collections import deque
from datetime import datetime
import psutil
import numpy as np

logger = logging.getLogger(__name__)

class AIThreatMonitor:
    """AI система мониторинга угроз"""
    
    def __init__(self):
        self.active = False
        self.threat_level = 0
        self.anomalies = deque(maxlen=1000)
        self.baseline = {}
        self.patterns = []
        
    def start(self):
        """Запуск мониторинга"""
        self.active = True
        self.collect_baseline()
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        logger.info("AI мониторинг запущен")
    
    def collect_baseline(self, duration=60):
        """Сбор базовой линии поведения"""
        start = time.time()
        samples = []
        
        while time.time() - start < duration:
            sample = {
                'cpu': psutil.cpu_percent(),
                'memory': psutil.virtual_memory().percent,
                'connections': len(psutil.net_connections()),
                'bytes_sent': psutil.net_io_counters().bytes_sent,
                'bytes_recv': psutil.net_io_counters().bytes_recv,
                'processes': len(psutil.pids())
            }
            samples.append(sample)
            time.sleep(1)
        
        # Расчет средних значений
        self.baseline = {
            key: np.mean([s[key] for s in samples])
            for key in samples[0].keys()
        }
        
    def detect_anomaly(self, current: Dict) -> bool:
        """Обнаружение аномалий"""
        if not self.baseline:
            return False
        
        # Простая проверка отклонений
        for key, value in current.items():
            if key in self.baseline:
                deviation = abs(value - self.baseline[key]) / (self.baseline[key] + 1)
                if deviation > 2.0:  # Отклонение более 200%
                    self.anomalies.append({
                        'timestamp': datetime.now(),
                        'type': key,
                        'value': value,
                        'baseline': self.baseline[key],
                        'deviation': deviation
                    })
                    return True
        return False
    
    def _monitor_loop(self):
        """Основной цикл мониторинга"""
        while self.active:
            try:
                current = {
                    'cpu': psutil.cpu_percent(),
                    'memory': psutil.virtual_memory().percent,
                    'connections': len(psutil.net_connections()),
                    'processes': len(psutil.pids())
                }
                
                if self.detect_anomaly(current):
                    self.threat_level = min(100, self.threat_level + 10)
                    logger.warning(f"Обнаружена аномалия! Уровень угрозы: {self.threat_level}")
                else:
                    self.threat_level = max(0, self.threat_level - 1)
                
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Ошибка мониторинга: {e}")
    
    def get_threat_report(self) -> Dict:
        """Получение отчета об угрозах"""
        return {
            'threat_level': self.threat_level,
            'anomalies_count': len(self.anomalies),
            'recent_anomalies': list(self.anomalies)[-10:],
            'baseline': self.baseline
        }


# =============================================
# utils/cleaner.py - Очистка и анти-форензика
# =============================================

import os
import subprocess
import shutil
from pathlib import Path

class SystemCleaner:
    """Очистка системы и анти-форензика"""
    
    def __init__(self):
        self.cleaned_items = []
        
    def full_cleanup(self, level='standard'):
        """Полная очистка системы"""
        logger.info(f"Запуск очистки уровня: {level}")
        
        if level in ['standard', 'deep', 'paranoid']:
            self.clear_logs()
            self.clear_cache()
            self.clear_temp()
            
        if level in ['deep', 'paranoid']:
            self.clear_bash_history()
            self.clear_dns_cache()
            self.clear_thumbnails()
            
        if level == 'paranoid':
            self.secure_ram_wipe()
            self.clear_swap()
            
        return self.cleaned_items
    
    def clear_logs(self):
        """Очистка системных логов"""
        log_paths = [
            '/var/log/syslog',
            '/var/log/auth.log',
            '/var/log/kern.log',
            '/tmp/*.log'
        ]
        
        for path in log_paths:
            try:
                if '*' in path:
                    import glob
                    for file in glob.glob(path):
                        self._secure_delete(file)
                elif Path(path).exists():
                    self._secure_delete(path)
                    Path(path).touch()  # Создаем пустой файл
                    self.cleaned_items.append(path)
            except Exception as e:
                logger.debug(f"Не удалось очистить {path}: {e}")
    
    def clear_cache(self):
        """Очистка кэша"""
        cache_dirs = [
            Path.home() / '.cache',
            '/var/cache/apt/archives',
            '/tmp'
        ]
        
        for dir_path in cache_dirs:
            try:
                if Path(dir_path).exists():
                    shutil.rmtree(dir_path, ignore_errors=True)
                    Path(dir_path).mkdir(exist_ok=True)
                    self.cleaned_items.append(str(dir_path))
            except:
                pass
    
    def clear_temp(self):
        """Очистка временных файлов"""
        subprocess.run(['rm', '-rf', '/tmp/*'], capture_output=True, shell=True)
        subprocess.run(['rm', '-rf', '/var/tmp/*'], capture_output=True, shell=True)
        self.cleaned_items.append('/tmp/*')
    
    def clear_bash_history(self):
        """Очистка истории bash"""
        history_files = [
            Path.home() / '.bash_history',
            Path.home() / '.zsh_history',
            Path('/root/.bash_history')
        ]
        
        for file in history_files:
            if file.exists():
                self._secure_delete(str(file))
                file.touch()
                self.cleaned_items.append(str(file))
    
    def clear_dns_cache(self):
        """Очистка DNS кэша"""
        subprocess.run(['systemctl', 'restart', 'systemd-resolved'], capture_output=True)
        subprocess.run(['resolvectl', 'flush-caches'], capture_output=True)
        self.cleaned_items.append('DNS cache')
    
    def clear_thumbnails(self):
        """Очистка миниатюр"""
        thumb_dir = Path.home() / '.cache/thumbnails'
        if thumb_dir.exists():
            shutil.rmtree(thumb_dir, ignore_errors=True)
            self.cleaned_items.append(str(thumb_dir))
    
    def secure_ram_wipe(self):
        """Безопасная очистка RAM"""
        try:
            # Очистка кэша страниц
            subprocess.run(['sync'], capture_output=True)
            subprocess.run(['echo', '3', '>', '/proc/sys/vm/drop_caches'], 
                         shell=True, capture_output=True)
            
            # smem если доступен
            subprocess.run(['smem', '-k'], capture_output=True, timeout=30)
            self.cleaned_items.append('RAM