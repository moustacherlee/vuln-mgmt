# -*- coding: utf-8 -*-
"""漏洞扫描平台适配器基类。

每个子类封装一个扫描平台的特有逻辑：
- Excel 列名 → 内部字段映射
- 原始 Excel 解析规则
- 漏洞身份指纹算法（同一漏洞判定）
- 特殊字段提取（从描述中解析软件名等）
- 列类型推断

新增平台时只需继承此类并实现抽象方法，然后在 platforms/__init__.py 注册即可。
"""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from io import BytesIO
from typing import Any

from app.column_types import VARCHAR_DEFAULT


class BasePlatform(ABC):
    """扫描平台适配器抽象基类。"""

    # ── 子类必须覆盖 ──────────────────────────────────────────────

    @property
    @abstractmethod
    def platform_id(self) -> str:
        """唯一标识，用于数据库存储和 API 路由（如 'aliyun_security_center'）。"""
        ...

    @property
    @abstractmethod
    def platform_name(self) -> str:
        """人类可读的平台名称（如 '阿里云安全中心'）。"""
        ...

    @property
    @abstractmethod
    def field_labels(self) -> dict[str, list[str]]:
        """扫描器列名 → 内部字段的映射。

        key: 内部字段名（如 source_vuln_id, cve_number, container_name 等）
        value: 该字段在平台导出 Excel 中可能出现的列名列表（支持多个别名）
        """
        ...

    @abstractmethod
    def compute_identity_key(self, record: dict) -> str:
        """从解析后的记录计算漏洞身份指纹（原始串，非哈希）。

        同一漏洞判定依赖此函数：两次扫描中 identity_key 相同的记录视为同一漏洞。
        """
        ...

    @abstractmethod
    def parse_excel(self, content: bytes) -> list[dict]:
        """解析平台导出的 Excel 文件，返回标准化记录列表。

        每条记录必须包含至少以下字段（如有）：
        - source_vuln_id: 平台漏洞ID
        - vuln_name: 漏洞名称
        - cve_number: CVE编号
        - vuln_description: 漏洞说明
        - fingerprint / match_key: 数据指纹（用于历史漏洞库对账）
        - identity_key: 身份指纹哈希（用于同系统内对账）
        """
        ...

    @abstractmethod
    def detect(self, headers: list[str]) -> bool:
        """根据 Excel 表头判断是否为本平台的导出文件。

        返回 True 表示该文件应由此适配器处理。
        """
        ...

    # ── 可选覆盖 ──────────────────────────────────────────────────

    @property
    def long_text_labels(self) -> frozenset[str]:
        """导出中常见的长文本列，建表时使用 TEXT 而非 VARCHAR。"""
        return frozenset({
            "漏洞说明", "修复建议", "CVE编号", "扩展信息",
            "标签", "修复原因", "漏洞地址", "镜像名称",
            "影响资产备注名称",
        })

    def infer_sql_type(self, label: str, max_len: int = 0) -> str:
        """根据列名和样本最大长度推断 SQL 列类型。"""
        if label.strip() in self.long_text_labels or max_len > 512:
            return "TEXT"
        return VARCHAR_DEFAULT

    def extract_software(self, desc: Any) -> str | None:
        """从漏洞说明中提取软件名（子类可覆盖正则）。"""
        import re

        if desc is None or (isinstance(desc, float) and str(desc) == "nan"):
            return None
        m = re.search(r"软件[:：]([^\n]+)", str(desc))
        return m.group(1).strip() if m else None

    def extract_path(self, desc: Any) -> str | None:
        """从漏洞说明中提取路径（子类可覆盖正则）。"""
        import re

        if desc is None or (isinstance(desc, float) and str(desc) == "nan"):
            return None
        m = re.search(r"路径[:：]([^\n]+)", str(desc))
        return m.group(1).strip() if m else None

    def extract_cve_base(self, cve: Any) -> str | None:
        """提取 CVE 基础编号（去掉括号内详情）。"""
        import re

        if cve is None or (isinstance(cve, float) and str(cve) == "nan"):
            return None
        s = str(cve).strip()
        m = re.match(r"([A-Z]+-\d+-\d+|AVD-\d+-\d+)", s)
        return m.group(1) if m else s.split("(")[0].strip()

    def extract_container_name_from_desc(self, desc: Any) -> str | None:
        """从漏洞说明中解析容器名（子类可覆盖正则）。"""
        import re

        if desc is None or (isinstance(desc, float) and str(desc) == "nan"):
            return None
        m = re.search(r"ContainerName\s*[:：]\s*([^,;\n]+)", str(desc), re.IGNORECASE)
        if not m:
            return None
        name = m.group(1).strip()
        return None if name.lower() in ("nan", "none", "null", "-") else name

    # ── 工具方法 ──────────────────────────────────────────────────

    @staticmethod
    def _cell(row, col: str, default: str = "") -> str:
        """从 DataFrame 行安全取值。"""
        import pandas as pd

        val = row.get(col)
        if pd.isna(val):
            return default
        if isinstance(val, pd.Timestamp):
            return val.strftime("%Y-%m-%d %H:%M:%S")
        return str(val).strip()

    @staticmethod
    def _cell_any(row, *cols: str, default: str = "") -> str:
        """从 DataFrame 行按优先级取值（支持列名末尾空格等变体）。"""
        for col in cols:
            if col in row.index:
                v = BasePlatform._cell(row, col)
                if v:
                    return v
        return default

    @staticmethod
    def identity_key_hash(raw: str) -> str:
        """SHA-256 哈希，定长索引入库。"""
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _norm(value: Any) -> str:
        """归一化字段值用于比对。"""
        if value is None:
            return ""
        s = str(value).strip()
        return "" if s.lower() in ("nan", "none", "<na>") else s.lower()

    # ── 列映射辅助 ────────────────────────────────────────────────

    # ── 指纹接口（平台绑定的同一漏洞判定） ────────────────────────

    def get_identity_key(self, record: dict) -> str:
        """从解析后的记录返回哈希后的身份指纹。

        每条记录在 parse_excel 中已携带 identity_key，
        此方法提供统一访问入口并处理缺省情况。
        """
        ik = record.get("identity_key")
        if ik:
            return str(ik)
        # 兜底：现场计算（不应走到这里，但保证健壮性）
        return self.identity_key_hash(self.compute_identity_key(record))

    def compute_identity_key_from_row(
        self, row_data: dict[str, str], columns: list[dict]
    ) -> str:
        """从数据库行数据（col_key → value）反推身份指纹。

        用于 backfill / recompute 等已有行数据但无原始 record 的场景。
        通过 build_column_map 反向映射 col_key → 内部字段名，
        再调用平台自身的 compute_identity_key。
        """
        col_map = self.build_column_map(columns)
        # 反向：col_key → field_name
        key_to_field: dict[str, str] = {}
        for field, col_key in col_map.items():
            key_to_field[col_key] = field
        # 构建 record 供平台指纹算法使用
        record: dict[str, str] = {}
        for col_key, val in row_data.items():
            field = key_to_field.get(col_key, col_key)
            if field not in record:
                record[field] = str(val).strip() if val is not None else ""
        raw = self.compute_identity_key(record)
        return self.identity_key_hash(raw)

    def build_column_map(self, columns: list[dict]) -> dict[str, str]:
        """根据系统表列定义，将内部字段名映射到物理列 key。

        用于扫描导入时将 record[field] 写入 row[col_key]。
        返回 {field_name: col_key}。
        """
        label_to_key: dict[str, str] = {}
        key_set: set[str] = set()
        for c in columns:
            label_to_key[c["label"].strip()] = c["key"]
            label_to_key[c["label"]] = c["key"]  # 兼容无末尾空格
            key_set.add(c["key"])

        mapping: dict[str, str] = {}
        for field, labels in self.field_labels.items():
            matched = False
            for label in labels:
                if label in label_to_key:
                    mapping[field] = label_to_key[label]
                    matched = True
                    break
            # fallback: 平台解析后 _extract_columns_from_records 直接用内部
            # 字段名作为列 key，此时 field == key，无需通过外部标签中转
            if not matched and field in key_set:
                mapping[field] = field
        return mapping

    def record_to_row_data(self, record: dict, col_map: dict[str, str]) -> dict[str, str]:
        """将解析后的 record 转换为数据库写入的 row_data (col_key → value)。"""
        row: dict[str, str] = {}
        for field, col_key in col_map.items():
            val = record.get(field)
            row[col_key] = "" if val is None else str(val).strip()
        return row

    def is_scanner_system(self, columns: list[dict]) -> bool:
        """判断系统表的列是否匹配本平台的扫描器格式。

        兼顾两种初始化路径：
        1. 原始 CSV 上传 → 列 label 为外部表头（如 "ID"、"Name"）
        2. 平台适配器解析 → 列 key/label 为内部字段名（如 source_vuln_id）
        """
        labels = {c["label"].strip() for c in columns}
        keys = {c["key"] for c in columns}
        field_labels = self.field_labels
        required_fields = ["source_vuln_id", "cve_number"]
        for rf in required_fields:
            if rf not in field_labels:
                continue
            # 外部表头匹配 或 内部字段名直接作为列 key
            if not any(lbl in labels for lbl in field_labels[rf]) and rf not in keys:
                return False
        return True
