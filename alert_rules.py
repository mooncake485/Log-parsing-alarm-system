#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
简化的告警规则配置文件
"""

# 告警级别定义
ALERT_LEVELS = {
    "info": 1,
    "warning": 2, 
    "error": 3,
    "critical": 4
}

# 复合事件检测参数
COMPOSITE_EVENT_CONFIG = {
    "time_window_minutes": 5,
    "max_failed_logins": 3,
    "min_events_for_frequency": 10,
    "abnormal_interval_threshold": 60,
    "frequency_std_multiplier": 2.0,
}

# 简化的原子事件规则
ATOMIC_RULES = {
    "BACKUP": [
        {
            "pattern": r"backup.*start",
            "level": "info",
            "desc": "备份开始"
        },
        {
            "pattern": r"backup.*finish",
            "level": "info",
            "desc": "备份完成"
        },
        {
            "pattern": r"backup.*failed",
            "level": "error",
            "desc": "备份失败"
        }
    ],
    "RESTORE": [
        {
            "pattern": r"restore.*start",
            "level": "info",
            "desc": "恢复开始"
        },
        {
            "pattern": r"restore.*finish",
            "level": "info",
            "desc": "恢复完成"
        },
        {
            "pattern": r"restore.*failed",
            "level": "error",
            "desc": "恢复失败"
        }
    ],
    "ERROR": [
        {
            "pattern": r"error|exception|failed",
            "level": "error",
            "desc": "错误事件"
        }
    ],
    "CRITICAL": [
        {
            "pattern": r"critical|fatal|panic",
            "level": "critical",
            "desc": "严重错误"
        }
    ],
    "WARNING": [
        {
            "pattern": r"warning|caution",
            "level": "warning",
            "desc": "警告事件"
        }
    ],
    "CLR_DBC":[
        {
            "pattern": r".*clear dead connect session_id.*",
            "level": "warning",
            "desc": "清理僵死连接"
        }

    ],
    "UndoMaint": [
        {
            "pattern": r".*skip rollback repairing.*",
            "level": "warning",
            "desc": "跳过回滚修复"
        },
        {
            "pattern": r".*old_delay_num.*",
            "level": "info",
            "desc": "undo维护信息"
        },
        {
            "pattern": r".*undo uncommit num.*",
            "level": "info",
            "desc": "undo回滚中未提交事务个数"
        },
        {
            "pattern": r".*redo umcommit num.*",
            "level": "info",
            "desc": "redo修复中已提交事务个数"
        }

    ],
    "BUILD_LIDX": [
        {
            "pattern": r".* build, index rows.*",
            "level": "info",
            "desc": "构建索引的一个的分区或非分区索引数据"
        }
    ],
    "LOAD_DATA": [
        {
            "pattern": r".*Load by.*",
            "level": "info",
            "desc": "从网络流中加载指定表的数据，记载命令"
        },
        {
            "pattern": r".*Load finish,table.*",
            "level": "info",
            "desc": "从网络流中加载指定表数据完成"
        }
    ],
    "UNLK_LBUF_ERR": [
        {
            "pattern": r".*Thd.*Not owned.*",
            "level": "error",
            "desc": "未知错误"
        }
    ],
    "OV_APPEND": [
        {
            "pattern": r".*free space chunk.*",
            "level": "info",
            "desc": "chunk的再分配"
        }
    ],
    "MEM": [
        {
            "pattern": r".*task mem.*",
            "level": "info",
            "desc": "内存记载消耗"
        },
        {
            "pattern": r".*mc_realloc.*",
            "level": "error",
            "desc": "内存分配错误"
        },
        {
            "pattern": r".*mc_free.*",
            "level": "error",
            "desc": "内存释放错误"
        },
        {
            "pattern": r".*GMem.*",
            "level": "error",
            "desc": "内存异常"
        }
    ],
    "TRANS_WRAP": [
        {
            "pattern": r".*set tab_rebuild_limit.*",
            "level": "info",
            "desc": "设置表重建限制调整"
        }
    ],
    "ALT_SYSVAR": [
        {
            "pattern": r".*set str_trunc_warning to.*",
            "level": "info",
            "desc": "设置事务阶段警告配置调整"
        }
    ],
    "TCP_NET_ERR": [
        {
            "pattern": r".*System is repairing.*",
            "level": "warning",
            "desc": "系统正在启动修复中"
        },
        {
            "pattern": r".*Alloc socket failure.*",
            "level": "error",
            "desc": "accept创建socket失败，拒绝连接建立"
        },
        {
            "pattern": r".*POLLIN.*",
            "level": "info",
            "desc": "会话连接已关闭"
        },{
            "pattern": r".*Login in with no data.*",
            "level": "error",
            "desc": "网络输入缓冲区没有数据"
        },{
            "pattern": r".*Login in with incorrected data format.*",
            "level": "error",
            "desc": "建立sock后收到登录验证信息不正确"
        },{
            "pattern": r".*Login in with incorrected data format.*",
            "level": "error",
            "desc": "建立sock后收到登录验证信息不正确"
        },{
            "pattern": r".*Datagram format error in io channel connecting.*",
            "level": "error",
            "desc": "违反虚谷数据库通讯协议"
        },{
            "pattern": r".*Connect exceeding max_user_num.*",
            "level": "error",
            "desc": "超过最大用户会话数"
        },{
            "pattern": r".*Socket error 1.*",
            "level": "error",
            "desc": "连接状态为空闲态时，select模式检查到网络错，删除该连接"
        },{
            "pattern": r".*Socket error 2.*",
            "level": "error",
            "desc": "连接状态为非空闲态时，select模式检查到网络错，关闭sock，设置连接无效等候关闭连接"
        }
    ] 
}

# 复合事件规则
COMPOSITE_RULES = {
    "RAPID_FAILED_LOGINS": {
        "description": "短时间内同一IP多次登录失败",
        "conditions": ["same_ip", "multiple_failures", "time_window"],
        "level": "error",
        "thresholds": {"max_failures": 3, "time_window_minutes": 5}
    },
    "ABNORMAL_FREQUENCY": {
        "description": "事件频率异常",
        "conditions": ["frequency_analysis", "statistical_outlier"],
        "level": "warning",
        "thresholds": {"min_events": 10, "std_multiplier": 2.0}
    },
    "GSTO_WARNING":{
        "description":"存储异常警告",
        "conditions":["freq_counts","if_handshake","time_windows"],
        "level":"warning",
        "thresholds":{"min_gsto_warning":10,"if_handshake_times":0,"time_window_minutes":5}
    },
    "IB_NET_ABNORMAL":{
        "description":"IB网络异常",
        "conditions":["ib_net_err","time_windows"],
        "level":"error",
        "thresholds":{"net_log_count":5,"time_window_minutes":5}
    },
    "JOB_ERR":{
        "description":"JOB任务错误",
        "conditions":["job_err","time_windows"],
        "level":"error",
        "thresholds":{"job_err_count":1,"time_window_minutes":1}
    },
    "Lock_Err":{
        "description":"锁异常",
        "conditions":["lock_err","time_windows"],
        "level":"error",
        "thresholds":{"lock_err_count":1,"time_window_minutes":1}
    },
    "MEDIA_ERR":{
        "description":"硬盘媒介错误",
        "conditions":["media_err","time_windows"],
        "level":"error",
        "thresholds":{"media_err_count":1,"time_window_minutes":1}
    },
    "MIGRATE_STORE":{
        "description":"存储迁移警告",
        "conditions":["migrate_info","gsto_info","time_windows"],
        "level":"warning",
        "thresholds":{"migrate_count":10,"time_window_minutes":10,"gsto_info_err":1}
    }
    

}

# IP白名单
IP_WHITELIST = ["127.0.0.1", "localhost", "::1"]

# 用户白名单
USER_WHITELIST = ["system", "admin", "root"]

# 时间窗口配置
TIME_WINDOWS = {
    "short": 300,
    "medium": 1800,
    "long": 3600,
    "day": 86400
}

# 频率分析配置
FREQUENCY_CONFIG = {
    "baseline_period_hours": 24,
    "min_data_points": 10,
    "outlier_threshold": 2.0,
    "smoothing_factor": 0.1
}

# 告警抑制规则
ALERT_SUPPRESSION = {
    "same_event_minutes": 5,
    "same_ip_minutes": 10,
    "same_user_minutes": 15
}

def custom_rule_functions():
    return {
        "check_working_hours": lambda timestamp: 9 <= timestamp.hour <= 18,
        "check_weekend": lambda timestamp: timestamp.weekday() >= 5,
        "is_business_critical": lambda description: any(
            keyword in description.lower() 
            for keyword in ["payment", "transaction", "order", "customer"]
        )
    }
