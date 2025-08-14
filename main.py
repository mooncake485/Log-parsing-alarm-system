#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日志解析告警系统 - 主入口文件
"""

import sys
import os
from datetime import datetime

# 添加当前目录到Python路径
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from log_parser import LogParser

def main():
    
    #打印分隔线
    print("="*60)
    print("日志解析告警系统 ")
    print("="*60)
    
    # 检查文件是否存在
    if not os.path.exists("TRACE.log.LOG"):
        print("错误: 找不到日志文件 TRACE.log.LOG")
        return
    
    if not os.path.exists("alert_rules.py"):
        print("错误: 找不到规则配置文件 alert_rules.py")
        return
    
    print("\n启动日志解析器...")
    
    try:
        run_parser()
            
    except KeyboardInterrupt:
        print("\n\n用户取消操作")
    except Exception as e:
        print(f"\n运行出错: {e}")

def run_parser():
    """运行解析器"""
    print("\n启动解析器...")
    
    start_time = datetime.now()
    parser = LogParser("alert_rules.py")
    report = parser.parse_and_alert("TRACE.log.LOG")
    
    if report:
        # 保存报告
        parser.save_report(report, "analysis_report.json")
        
        # 打印摘要
        parser.print_summary(report)
        
        # 生成详细异常事件报告
        generate_detailed_alert_report(report)
        
        processing_time = (datetime.now() - start_time).total_seconds()
        print(f"\n解析完成，耗时 {processing_time:.2f} 秒")
    else:
        print("解析失败")

def generate_detailed_alert_report(report):
    """生成异常事件行号及原因报告"""
    print("\n" + "="*60)
    print("异常事件行号及原因")
    print("="*60)
    
    alerts = report.get("alerts", [])
    if not alerts:
        print("未发现异常事件")
        return
    
    # 按告警级别分组
    error_alerts = [a for a in alerts if a.get("level") == "error"]
    warning_alerts = [a for a in alerts if a.get("level") == "warning"]
    info_alerts = [a for a in alerts if a.get("level") == "info"]
    
    # 打印错误告警
    if error_alerts:
        print(f"\n错误告警 ({len(error_alerts)} 个):")
        print("-" * 40)
        for i, alert in enumerate(error_alerts, 1):
            print_alert_summary(alert, i, "错误")
    
    # 打印警告告警
    if warning_alerts:
        print(f"\n警告告警 ({len(warning_alerts)} 个):")
        print("-" * 40)
        for i, alert in enumerate(warning_alerts, 1):
            print_alert_summary(alert, i, "警告")
    
    # 打印信息告警（只显示前5个）
    if info_alerts:
        print(f"\n信息告警 (显示前5个):")
        print("-" * 40)
        for i, alert in enumerate(info_alerts[:5], 1):
            print_alert_summary(alert, i, "信息")
        if len(info_alerts) > 5:
            print(f"... 还有 {len(info_alerts) - 5} 个信息告警")

def print_alert_summary(alert, index, level_name):
    """打印告警摘要：行号和原因"""
    print(f"\n{index}. {level_name}告警:")
    print(f"   原因: {alert.get('description', '无描述')}")
    
    # 匹配的行号
    matched_lines = alert.get('metadata', {}).get('matched_lines', [])
    if matched_lines:
        print(f"   行号: {', '.join(map(str, matched_lines[:10]))}")
        if len(matched_lines) > 10:
            print(f"   ... 还有 {len(matched_lines) - 10} 行")
    else:
        print(f"   行号: 无")

if __name__ == "__main__":
    main() 