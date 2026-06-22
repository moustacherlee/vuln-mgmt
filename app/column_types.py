# -*- coding: utf-8 -*-
"""动态表列 SQL 类型推断。"""

from __future__ import annotations

# 扫描器导出中常见长文本列，初始化时一律用 TEXT
LONG_TEXT_LABELS = frozenset(
    {
        "漏洞说明",
        "修复建议",
        "CVE编号",
        "扩展信息",
        "标签",
        "修复原因",
        "漏洞地址",
        "镜像名称",
        "影响资产备注名称",
    }
)

VARCHAR_DEFAULT = "VARCHAR(512)"


def infer_sql_type_for_label(label: str, max_len: int = 0) -> str:
    """根据表头与样本最大长度推断列类型。"""
    if label.strip() in LONG_TEXT_LABELS or max_len > 512:
        return "TEXT"
    return VARCHAR_DEFAULT
