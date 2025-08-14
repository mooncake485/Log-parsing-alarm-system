#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日志解析告警系统
支持更复杂的规则匹配、复合事件检测、频率分析
"""

import re
import numpy as np
import pandas as pd
from collections import defaultdict, Counter, deque
from datetime import datetime, timedelta
import os
from typing import List, Dict, Tuple, Optional, Set, Any
import json
import logging
from dataclasses import dataclass, asdict
from enum import Enum
import importlib.util
from pathlib import Path

# 配置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class AlertLevel(Enum):
    """告警级别枚举"""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"

@dataclass
class LogEntry:
    """日志条目数据结构"""
    node_id: str
    db_id: str
    trace_type: str
    timestamp: datetime
    description: str
    raw_line: str
    line_number: int

@dataclass
class AlertEvent:
    """告警事件数据结构"""
    level: AlertLevel
    pattern: str
    description: str
    count: int
    frequency: float
    affected_ips: Set[str]
    affected_users: Set[str]
    time_range: Tuple[datetime, datetime]
    event_type: str
    confidence: float
    metadata: Dict[str, Any]

class LogParser:
    """日志解析器"""
    
    def __init__(self, rules_file: str = "alert_rules.py"):
        """
        初始化日志解析器
        
        Args:
            rules_file: 规则配置文件路径
        """
        self.rules_file = rules_file
        self.rules_config = self._load_rules_config()
        self.alert_levels = self.rules_config.get("ALERT_LEVELS", {})
        
        # 分隔符定义
        self.column_separator = b'\x1f\x09'
        self.row_separator = b'\x1e\x0d\x0a'
        
        # 复合事件检测参数
        composite_config = self.rules_config.get("COMPOSITE_EVENT_CONFIG", {})
        self.time_window = timedelta(minutes=composite_config.get("time_window_minutes", 5))
        self.max_failed_logins = composite_config.get("max_failed_logins", 3)
        
        # 告警抑制
        self.suppression_config = self.rules_config.get("ALERT_SUPPRESSION", {})
        self.suppressed_alerts = deque(maxlen=1000)
        
        # 统计信息
        self.stats = {
            "total_lines": 0,
            "valid_lines": 0,
            "alerts": defaultdict(int),
            "suppressed_alerts": 0,
            "processing_time": 0
        }
        
        # 频率分析缓存
        self.frequency_cache = {}
        
        logger.info("日志解析器初始化完成")
    
    def _load_rules_config(self) -> Dict:
        """加载规则配置"""
        try:
            spec = importlib.util.spec_from_file_location("alert_rules", self.rules_file)
            rules_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(rules_module)
            
            config = {
                "ALERT_LEVELS": getattr(rules_module, "ALERT_LEVELS", {}),
                "ATOMIC_RULES": getattr(rules_module, "ATOMIC_RULES", {}),
                "COMPOSITE_RULES": getattr(rules_module, "COMPOSITE_RULES", {}),
                "COMPOSITE_EVENT_CONFIG": getattr(rules_module, "COMPOSITE_EVENT_CONFIG", {}),
                "IP_WHITELIST": getattr(rules_module, "IP_WHITELIST", []),
                "USER_WHITELIST": getattr(rules_module, "USER_WHITELIST", []),
                "TIME_WINDOWS": getattr(rules_module, "TIME_WINDOWS", {}),
                "FREQUENCY_CONFIG": getattr(rules_module, "FREQUENCY_CONFIG", {}),
                "ALERT_SUPPRESSION": getattr(rules_module, "ALERT_SUPPRESSION", {})
            }
            
            logger.info(f"成功加载规则配置: {len(config['ATOMIC_RULES'])} 个原子规则, {len(config['COMPOSITE_RULES'])} 个复合规则")
            return config
            
        except Exception as e:
            logger.error(f"加载规则配置失败: {e}")
            return {}
    
    def _parse_log_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """解析单行日志"""
        try:
            line_str = line.strip()
            if not line_str:
                return None
            
            # 使用列分隔符分割
            parts = line_str.split('\x1f\x09')
            if len(parts) < 5:
                return None
            
            node_id = parts[0].strip()
            db_id = parts[1].strip()
            trace_type = parts[2].strip()
            timestamp_str = parts[3].strip()
            description = parts[4].strip()
            
            # 解析时间戳
            try:
                timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return None
            
            return LogEntry(
                node_id=node_id,
                db_id=db_id,
                trace_type=trace_type,
                timestamp=timestamp,
                description=description,
                raw_line=line_str,
                line_number=line_number
            )
            
        except Exception as e:
            logger.debug(f"解析日志行失败 (行 {line_number}): {e}")
            return None
    
    def _batch_parse_logs(self, log_file: str) -> List[LogEntry]:
        """解析日志文件"""
        entries = []
        start_time = datetime.now()
        
        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f):
                    if i % 10000 == 0:
                        logger.info(f"已处理 {i} 行日志")
                    
                    entry = self._parse_log_line(line.strip(), i + 1)
                    if entry:
                        entries.append(entry)
                        self.stats["valid_lines"] += 1
                    
                    self.stats["total_lines"] += 1
                    
        except Exception as e:
            logger.error(f"解析日志失败: {e}")
        
        processing_time = (datetime.now() - start_time).total_seconds()
        self.stats["processing_time"] = processing_time
        
        logger.info(f"成功解析 {len(entries)} 条有效日志，耗时 {processing_time:.2f} 秒")
        return entries
    
    def _create_indexes(self, entries: List[LogEntry]) -> Dict[str, Any]:
        """创建索引"""
        indexes = {
            "ip_index": defaultdict(list),
            "user_index": defaultdict(list),
            "type_index": defaultdict(list),
            "time_index": defaultdict(list),
            "keyword_index": defaultdict(list)
        }
        
        # 关键词提取模式
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        user_pattern = r'user[:\s]+([^\s,]+)'
        
        for i, entry in enumerate(entries):
            # IP索引
            ips = re.findall(ip_pattern, entry.description)
            for ip in ips:
                if ip not in self.rules_config.get("IP_WHITELIST", []):
                    indexes["ip_index"][ip].append(i)
            
            # 用户索引
            user_match = re.search(user_pattern, entry.description, re.IGNORECASE)
            if user_match:
                user = user_match.group(1)
                if user not in self.rules_config.get("USER_WHITELIST", []):
                    indexes["user_index"][user].append(i)
            
            # 类型索引
            indexes["type_index"][entry.trace_type].append(i)
            
            # 时间索引（按小时）
            hour = entry.timestamp.hour
            indexes["time_index"][hour].append(i)
            
            # 关键词索引
            keywords = re.findall(r'\b\w{4,}\b', entry.description.lower())
            for keyword in keywords:
                indexes["keyword_index"][keyword].append(i)
        
        logger.info(f"创建索引完成: {len(indexes['ip_index'])} IP, {len(indexes['user_index'])} 用户, {len(indexes['type_index'])} 类型, {len(indexes['time_index'])} 时间, {len(indexes['keyword_index'])} 关键词")
        return indexes
    
    def _detect_all_events(self, entries: List[LogEntry], indexes: Dict[str, Any]) -> List[AlertEvent]:
        """检测所有事件（原子事件 + 复合事件）"""
        all_alerts = []
        
        # 1. 检测原子事件
        atomic_alerts = self._detect_atomic_events(entries)
        all_alerts.extend(atomic_alerts)
        
        # 2. 检测复合事件
        composite_alerts = self._detect_composite_events(entries, indexes)
        all_alerts.extend(composite_alerts)
        
        logger.info(f"事件检测完成，发现 {len(atomic_alerts)} 个原子告警，{len(composite_alerts)} 个复合告警")
        return all_alerts
    
    def _detect_atomic_events(self, entries: List[LogEntry]) -> List[AlertEvent]:
        """检测原子事件"""
        alerts = []
        atomic_rules = self.rules_config.get("ATOMIC_RULES", {})
        
        # 创建描述文本向量
        descriptions = [entry.description for entry in entries]
        
        for rule_category, rules in atomic_rules.items():
            for rule in rules:
                pattern = re.compile(rule["pattern"], re.IGNORECASE)
                
                # 向量化匹配
                matches = [i for i, desc in enumerate(descriptions) 
                          if pattern.search(desc)]
                
                if matches:
                    matched_entries = [entries[i] for i in matches]
                    
                    # 提取影响信息
                    affected_ips, affected_users = self._extract_affected_entities(matched_entries)
                    
                    # 计算时间范围和频率
                    time_range, frequency = self._calculate_time_metrics(matched_entries)
                    
                    # 计算置信度
                    confidence = self._calculate_confidence(matches, len(entries), rule_category)
                    
                    alert = AlertEvent(
                        level=AlertLevel(rule["level"]),
                        pattern=rule["pattern"],
                        description=rule["desc"],
                        count=len(matches),
                        frequency=frequency,
                        affected_ips=affected_ips,
                        affected_users=affected_users,
                        time_range=time_range,
                        event_type=rule_category,
                        confidence=confidence,
                        metadata={
                            "rule_category": rule_category,
                            "pattern_matched": rule["pattern"],
                            "matched_lines": [entries[i].line_number for i in matches],
                            "event_category": "atomic"
                        }
                    )
                    
                    # 检查告警抑制
                    if not self._is_suppressed(alert):
                        alerts.append(alert)
                        self.stats["alerts"][rule["level"]] += len(matches)
                    else:
                        self.stats["suppressed_alerts"] += 1
        
        return alerts
        
        logger.info(f"规则匹配完成，发现 {len(alerts)} 个告警事件")
        return alerts
    
    def _extract_affected_entities(self, entries: List[LogEntry]) -> Tuple[Set[str], Set[str]]:
        """提取受影响的IP和用户"""
        affected_ips = set()
        affected_users = set()
        
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        user_pattern = r'user[:\s]+([^\s,]+)'
        
        for entry in entries:
            # 提取IP
            ips = re.findall(ip_pattern, entry.description)
            affected_ips.update(ips)
            
            # 提取用户
            user_match = re.search(user_pattern, entry.description, re.IGNORECASE)
            if user_match:
                affected_users.add(user_match.group(1))
        
        return affected_ips, affected_users
    
    def _calculate_time_metrics(self, entries: List[LogEntry]) -> Tuple[Tuple[datetime, datetime], float]:
        """计算时间指标"""
        timestamps = [entry.timestamp for entry in entries]
        time_range = (min(timestamps), max(timestamps))
        
        total_time = (time_range[1] - time_range[0]).total_seconds()
        frequency = len(entries) / max(total_time / 3600, 1)  # 每小时频率
        
        return time_range, frequency
    
    def _calculate_confidence(self, matches: List[int], total_entries: int, rule_category: str) -> float:
        """计算告警置信度"""
        if total_entries == 0:
            return 0.0
        
        # 基于匹配比例和规则类别计算置信度
        match_ratio = len(matches) / total_entries
        
        # 不同规则类别的权重
        category_weights = {
            "SECURITY_VIOLATION": 1.0,
            "SYSTEM_ERROR": 0.9,
            "DATABASE_ERROR": 0.8,
            "PERFORMANCE_ISSUE": 0.7,
            "LOGIN_FAILURE": 0.6
        }
        
        weight = category_weights.get(rule_category, 0.5)
        confidence = min(match_ratio * 10 * weight, 1.0)  # 归一化到0-1
        
        return confidence
    
    def _is_suppressed(self, alert: AlertEvent) -> bool:
        """检查告警是否被抑制"""
        current_time = datetime.now()
        
        for suppressed in self.suppressed_alerts:
            # 检查相同事件抑制
            if (alert.pattern == suppressed.pattern and 
                (current_time - suppressed.time_range[1]).total_seconds() < 
                self.suppression_config.get("same_event_minutes", 5) * 60):
                return True
            
            # 检查相同IP抑制
            if (alert.affected_ips and suppressed.affected_ips and
                alert.affected_ips & suppressed.affected_ips and
                (current_time - suppressed.time_range[1]).total_seconds() < 
                self.suppression_config.get("same_ip_minutes", 10) * 60):
                return True
        
        # 添加到抑制列表
        self.suppressed_alerts.append(alert)
        return False
    
    def _detect_composite_events(self, entries: List[LogEntry], 
                                indexes: Dict[str, Any]) -> List[AlertEvent]:
        """检测复合事件"""
        composite_alerts = []
        composite_rules = self.rules_config.get("COMPOSITE_RULES", {})
        
        # 检测快速失败登录
        for ip, indices in indexes["ip_index"].items():
            if len(indices) < 2:
                continue
            
            ip_entries = [entries[i] for i in indices]
            ip_entries.sort(key=lambda x: x.timestamp)
            
            # 检测时间窗口内的失败登录
            for i in range(len(ip_entries)):
                window_start = ip_entries[i].timestamp
                window_end = window_start + self.time_window
                
                window_entries = [
                    entry for entry in ip_entries[i:]
                    if entry.timestamp <= window_end and 
                    any(keyword in entry.description.lower() 
                        for keyword in ["failed", "denied", "error"])
                ]
                
                if len(window_entries) >= self.max_failed_logins:
                    alert = AlertEvent(
                        level=AlertLevel.ERROR,
                        pattern="rapid_failed_logins",
                        description=f"IP {ip} 在 {self.time_window} 内发生 {len(window_entries)} 次失败事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (self.time_window.total_seconds() / 3600),
                        affected_ips={ip},
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.8,
                        metadata={
                            "composite_type": "rapid_failures",
                            "ip_address": ip,
                            "failure_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    composite_alerts.append(alert)
                    break
        
        # 检测异常频率模式
        for trace_type, indices in indexes["type_index"].items():
            if len(indices) < 10:
                continue
            
            type_entries = [entries[i] for i in indices]
            type_entries.sort(key=lambda x: x.timestamp)
            
            # 计算时间间隔
            intervals = []
            for i in range(1, len(type_entries)):
                interval = (type_entries[i].timestamp - type_entries[i-1].timestamp).total_seconds()
                intervals.append(interval)
            
            if intervals:
                avg_interval = np.mean(intervals)
                std_interval = np.std(intervals)
                
                # 检测异常频率
                if avg_interval < 60 or std_interval > avg_interval * 2:
                    alert = AlertEvent(
                        level=AlertLevel.WARNING,
                        pattern="abnormal_frequency",
                        description=f"事件类型 {trace_type} 出现异常频率模式",
                        count=len(type_entries),
                        frequency=len(type_entries) / ((type_entries[-1].timestamp - type_entries[0].timestamp).total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(type_entries[0].timestamp, type_entries[-1].timestamp),
                        event_type="COMPOSITE",
                        confidence=0.7,
                        metadata={
                            "composite_type": "abnormal_frequency",
                            "event_type": trace_type,
                            "avg_interval": avg_interval,
                            "std_interval": std_interval,
                            "event_category": "composite"
                        }
                    )
                    composite_alerts.append(alert)
        
        # 检测新增的复合规则
        composite_alerts.extend(self._detect_new_composite_rules(entries, indexes))
        
        logger.info(f"复合事件检测完成，发现 {len(composite_alerts)} 个复合告警")
        return composite_alerts
    
    def _detect_new_composite_rules(self, entries: List[LogEntry], 
                                   indexes: Dict[str, Any]) -> List[AlertEvent]:
        """检测新增的复合规则"""
        alerts = []
        composite_rules = self.rules_config.get("COMPOSITE_RULES", {})
        
        # 检测 GSTO_WARNING - 存储异常警告
        if "GSTO_WARNING" in composite_rules:
            gsto_alerts = self._detect_gsto_warning(entries, composite_rules["GSTO_WARNING"])
            alerts.extend(gsto_alerts)
        
        # 检测 IB_NET_ABNORMAL - IB网络异常
        if "IB_NET_ABNORMAL" in composite_rules:
            ib_net_alerts = self._detect_ib_net_abnormal(entries, composite_rules["IB_NET_ABNORMAL"])
            alerts.extend(ib_net_alerts)
        
        # 检测 JOB_ERR - JOB任务错误
        if "JOB_ERR" in composite_rules:
            job_err_alerts = self._detect_job_err(entries, composite_rules["JOB_ERR"])
            alerts.extend(job_err_alerts)
        
        # 检测 Lock_Err - 锁异常
        if "Lock_Err" in composite_rules:
            lock_err_alerts = self._detect_lock_err(entries, composite_rules["Lock_Err"])
            alerts.extend(lock_err_alerts)
        
        # 检测 MEDIA_ERR - 硬盘媒介错误
        if "MEDIA_ERR" in composite_rules:
            media_err_alerts = self._detect_media_err(entries, composite_rules["MEDIA_ERR"])
            alerts.extend(media_err_alerts)
        
        # 检测 MIGRATE_STORE - 存储迁移警告
        if "MIGRATE_STORE" in composite_rules:
            migrate_alerts = self._detect_migrate_store(entries, composite_rules["MIGRATE_STORE"])
            alerts.extend(migrate_alerts)
        
        return alerts
    
    def _detect_gsto_warning(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测存储异常警告"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        min_gsto_warning = thresholds.get("min_gsto_warning", 10)
        time_window_minutes = thresholds.get("time_window_minutes", 5)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找包含 GSTO 相关关键词的日志
        gsto_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["gsto", "storage", "disk"]):
                gsto_entries.append(entry)
        
        if len(gsto_entries) >= min_gsto_warning:
            # 按时间窗口分组
            for i, entry in enumerate(gsto_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in gsto_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= min_gsto_warning:
                    alert = AlertEvent(
                        level=AlertLevel.WARNING,
                        pattern="gsto_warning",
                        description=f"存储异常警告：{len(window_entries)} 个相关事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.7,
                        metadata={
                            "composite_type": "gsto_warning",
                            "event_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _detect_ib_net_abnormal(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测IB网络异常"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        net_log_count = thresholds.get("net_log_count", 5)
        time_window_minutes = thresholds.get("time_window_minutes", 5)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找网络相关错误
        net_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["network", "socket", "connection", "ib_net"]):
                net_entries.append(entry)
        
        if len(net_entries) >= net_log_count:
            for i, entry in enumerate(net_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in net_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= net_log_count:
                    alert = AlertEvent(
                        level=AlertLevel.ERROR,
                        pattern="ib_net_abnormal",
                        description=f"IB网络异常：{len(window_entries)} 个网络错误事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.8,
                        metadata={
                            "composite_type": "ib_net_abnormal",
                            "network_error_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _detect_job_err(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测JOB任务错误"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        job_err_count = thresholds.get("job_err_count", 1)
        time_window_minutes = thresholds.get("time_window_minutes", 1)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找JOB相关错误
        job_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["job", "task", "scheduler"]):
                job_entries.append(entry)
        
        if len(job_entries) >= job_err_count:
            for i, entry in enumerate(job_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in job_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= job_err_count:
                    alert = AlertEvent(
                        level=AlertLevel.ERROR,
                        pattern="job_err",
                        description=f"JOB任务错误：{len(window_entries)} 个任务错误事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.9,
                        metadata={
                            "composite_type": "job_err",
                            "job_error_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _detect_lock_err(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测锁异常"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        lock_err_count = thresholds.get("lock_err_count", 1)
        time_window_minutes = thresholds.get("time_window_minutes", 1)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找锁相关错误
        lock_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["lock", "deadlock", "mutex"]):
                lock_entries.append(entry)
        
        if len(lock_entries) >= lock_err_count:
            for i, entry in enumerate(lock_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in lock_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= lock_err_count:
                    alert = AlertEvent(
                        level=AlertLevel.ERROR,
                        pattern="lock_err",
                        description=f"锁异常：{len(window_entries)} 个锁错误事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.9,
                        metadata={
                            "composite_type": "lock_err",
                            "lock_error_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _detect_media_err(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测硬盘媒介错误"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        media_err_count = thresholds.get("media_err_count", 1)
        time_window_minutes = thresholds.get("time_window_minutes", 1)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找媒介相关错误
        media_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["media", "disk", "hardware", "sector"]):
                media_entries.append(entry)
        
        if len(media_entries) >= media_err_count:
            for i, entry in enumerate(media_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in media_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= media_err_count:
                    alert = AlertEvent(
                        level=AlertLevel.ERROR,
                        pattern="media_err",
                        description=f"硬盘媒介错误：{len(window_entries)} 个媒介错误事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.9,
                        metadata={
                            "composite_type": "media_err",
                            "media_error_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _detect_migrate_store(self, entries: List[LogEntry], rule_config: Dict) -> List[AlertEvent]:
        """检测存储迁移警告"""
        alerts = []
        thresholds = rule_config.get("thresholds", {})
        migrate_count = thresholds.get("migrate_count", 10)
        time_window_minutes = thresholds.get("time_window_minutes", 10)
        time_window = timedelta(minutes=time_window_minutes)
        
        # 查找迁移相关事件
        migrate_entries = []
        for entry in entries:
            if any(keyword in entry.description.lower() for keyword in ["migrate", "migration", "transfer"]):
                migrate_entries.append(entry)
        
        if len(migrate_entries) >= migrate_count:
            for i, entry in enumerate(migrate_entries):
                window_start = entry.timestamp
                window_end = window_start + time_window
                
                window_entries = [
                    e for e in migrate_entries[i:]
                    if e.timestamp <= window_end
                ]
                
                if len(window_entries) >= migrate_count:
                    alert = AlertEvent(
                        level=AlertLevel.WARNING,
                        pattern="migrate_store",
                        description=f"存储迁移警告：{len(window_entries)} 个迁移事件",
                        count=len(window_entries),
                        frequency=len(window_entries) / (time_window.total_seconds() / 3600),
                        affected_ips=set(),
                        affected_users=set(),
                        time_range=(window_start, window_end),
                        event_type="COMPOSITE",
                        confidence=0.7,
                        metadata={
                            "composite_type": "migrate_store",
                            "migrate_count": len(window_entries),
                            "event_category": "composite"
                        }
                    )
                    alerts.append(alert)
                    break
        
        return alerts
    
    def _calculate_frequency_analysis(self, entries: List[LogEntry]) -> Dict:
        """计算频率分析"""
        frequency_stats = {
            "by_type": Counter(),
            "by_hour": Counter(),
            "by_ip": Counter(),
            "by_user": Counter(),
            "by_keyword": Counter(),
            "time_series": defaultdict(list),
            "correlations": {}
        }
        
        for entry in entries:
            # 基本统计
            frequency_stats["by_type"][entry.trace_type] += 1
            frequency_stats["by_hour"][entry.timestamp.hour] += 1
            
            # IP和用户统计
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            ips = re.findall(ip_pattern, entry.description)
            for ip in ips:
                frequency_stats["by_ip"][ip] += 1
            
            user_pattern = r'user[:\s]+([^\s,]+)'
            user_match = re.search(user_pattern, entry.description, re.IGNORECASE)
            if user_match:
                user = user_match.group(1)
                frequency_stats["by_user"][user] += 1
            
            # 关键词统计
            keywords = re.findall(r'\b\w{4,}\b', entry.description.lower())
            for keyword in keywords:
                frequency_stats["by_keyword"][keyword] += 1
            
            # 时间序列数据
            hour_key = f"{entry.timestamp.date()}_{entry.timestamp.hour}"
            frequency_stats["time_series"][hour_key].append(entry.trace_type)
        
        # 计算相关性
        if len(entries) > 10:
            frequency_stats["correlations"] = self._calculate_correlations(entries)
        
        return frequency_stats
    
    def _calculate_correlations(self, entries: List[LogEntry]) -> Dict:
        """计算事件相关性"""
        correlations = {}
        
        # 按类型分组
        type_groups = defaultdict(list)
        for entry in entries:
            type_groups[entry.trace_type].append(entry.timestamp)
        
        # 计算时间相关性
        type_names = list(type_groups.keys())
        if len(type_names) > 1:
            for i in range(len(type_names)):
                for j in range(i + 1, len(type_names)):
                    type1, type2 = type_names[i], type_names[j]
                    
                    # 计算时间间隔相关性
                    intervals1 = self._calculate_intervals(type_groups[type1])
                    intervals2 = self._calculate_intervals(type_groups[type2])
                    
                    if intervals1 and intervals2:
                        # 确保两个数组长度相同
                        min_len = min(len(intervals1), len(intervals2))
                        if min_len > 1:  # 至少需要2个点才能计算相关性
                            intervals1_trimmed = intervals1[:min_len]
                            intervals2_trimmed = intervals2[:min_len]
                            
                            try:
                                correlation = np.corrcoef(intervals1_trimmed, intervals2_trimmed)[0, 1]
                                if not np.isnan(correlation):
                                    correlations[f"{type1}_vs_{type2}"] = correlation
                            except Exception as e:
                                logger.debug(f"计算相关性失败: {e}")
        
        return correlations
    
    def _calculate_intervals(self, timestamps: List[datetime]) -> List[float]:
        """计算时间间隔"""
        if len(timestamps) < 2:
            return []
        
        sorted_times = sorted(timestamps)
        intervals = []
        
        for i in range(1, len(sorted_times)):
            interval = (sorted_times[i] - sorted_times[i-1]).total_seconds()
            intervals.append(interval)
        
        return intervals
    
    def parse_and_alert(self, log_file: str) -> Dict:
        """主解析和告警方法"""
        logger.info(f"开始解析日志文件: {log_file}")
        
        # 1. 批量解析日志
        entries = self._batch_parse_logs(log_file)
        
        if not entries:
            logger.warning("没有解析到有效的日志条目")
            return {}
        
        # 2. 创建索引
        indexes = self._create_indexes(entries)
        
        # 3. 检测所有事件（原子事件 + 复合事件）
        all_alerts = self._detect_all_events(entries, indexes)
        
        # 4. 频率分析
        frequency_stats = self._calculate_frequency_analysis(entries)
        
        # 7. 生成增强报告
        report = {
            "summary": {
                "total_lines": self.stats["total_lines"],
                "valid_lines": self.stats["valid_lines"],
                "total_alerts": len(all_alerts),
                "suppressed_alerts": self.stats["suppressed_alerts"],
                "alert_levels": dict(self.stats["alerts"]),
                "unique_ips": len(indexes["ip_index"]),
                "unique_users": len(indexes["user_index"]),
                "processing_time": self.stats["processing_time"]
            },
            "alerts": [
                {
                    "level": alert.level.value,
                    "pattern": alert.pattern,
                    "description": alert.description,
                    "count": alert.count,
                    "frequency": alert.frequency,
                    "affected_ips": list(alert.affected_ips),
                    "affected_users": list(alert.affected_users),
                    "time_range": [
                        alert.time_range[0].isoformat(),
                        alert.time_range[1].isoformat()
                    ],
                    "event_type": alert.event_type,
                    "confidence": alert.confidence,
                    "metadata": alert.metadata
                }
                for alert in all_alerts
            ],
            "frequency_analysis": {
                "by_type": dict(frequency_stats["by_type"]),
                "by_hour": dict(frequency_stats["by_hour"]),
                "top_ips": dict(frequency_stats["by_ip"].most_common(10)),
                "top_users": dict(frequency_stats["by_user"].most_common(10)),
                "top_keywords": dict(frequency_stats["by_keyword"].most_common(20)),
                "correlations": frequency_stats["correlations"]
            },
            "performance_metrics": {
                "parse_rate": self.stats["valid_lines"] / max(self.stats["total_lines"], 1),
                "alert_rate": len(all_alerts) / max(self.stats["valid_lines"], 1),
                "suppression_rate": self.stats["suppressed_alerts"] / max(len(all_alerts) + self.stats["suppressed_alerts"], 1)
            }
        }
        
        logger.info(f"解析完成: {report['summary']['total_alerts']} 个告警, {report['summary']['suppressed_alerts']} 个被抑制")
        return report
    
    def save_report(self, report: Dict, output_file: str):
        """保存报告到文件"""
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2, default=str)
            logger.info(f"报告已保存到: {output_file}")
        except Exception as e:
            logger.error(f"保存报告失败: {e}")
    
    def print_summary(self, report: Dict):
        """打印摘要信息"""
        summary = report["summary"]
        alerts = report["alerts"]
        performance = report["performance_metrics"]
        
        print("\n" + "="*70)
        print("增强版日志解析告警系统 - 分析报告")
        print("="*70)
        
        print(f"\n总体统计:")
        print(f"  总日志行数: {summary['total_lines']:,}")
        print(f"  有效日志行数: {summary['valid_lines']:,}")
        print(f"  解析率: {performance['parse_rate']:.2%}")
        print(f"  告警事件总数: {summary['total_alerts']}")
        print(f"  被抑制告警: {summary['suppressed_alerts']}")
        print(f"  抑制率: {performance['suppression_rate']:.2%}")
        print(f"  涉及IP数量: {summary['unique_ips']}")
        print(f"  涉及用户数量: {summary['unique_users']}")
        print(f"  处理时间: {summary['processing_time']:.2f} 秒")
        
        print(f"\n 告警级别统计:")
        for level, count in summary['alert_levels'].items():
            level_name = AlertLevel(level).name
            print(f"  {level_name}: {count}")
        
        print(f"\n 重要告警事件 (置信度 > 0.7):")
        high_confidence_alerts = [a for a in alerts if a['confidence'] > 0.7]
        for alert in high_confidence_alerts[:5]:
            print(f"  • {alert['description']} (置信度: {alert['confidence']:.2f})")
        
        print(f"\n 频率分析:")
        freq_analysis = report['frequency_analysis']
        print(f"  最活跃IP: {list(freq_analysis['top_ips'].keys())[:3]}")
        print(f"  最活跃用户: {list(freq_analysis['top_users'].keys())[:3]}")
        print(f"  热门关键词: {list(freq_analysis['top_keywords'].keys())[:5]}")
        
        if freq_analysis['correlations']:
            print(f"\n 事件相关性:")
            for correlation, value in list(freq_analysis['correlations'].items())[:3]:
                print(f"  {correlation}: {value:.3f}")
        
        print("="*70)


def main():
    """主函数"""
    parser = LogParser("alert_rules.py")
    
    # 解析日志文件
    report = parser.parse_and_alert("TRACE.log.LOG")
    
    if report:
        # 保存报告
        parser.save_report(report, "log_analysis_report.json")
        
        # 打印摘要
        parser.print_summary(report)
    else:
        print("解析失败，请检查日志文件")


if __name__ == "__main__":
    main() 