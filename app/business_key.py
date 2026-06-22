# -*- coding: utf-8 -*-
"""漏洞数据指纹：影响资产ID + 作用域 + 漏洞名称 → SHA-256 唯一键。

与 Test/vuln_compare_key.py 规范一致，用于导入对账判定「同一条漏洞实例」。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

HOST_SCOPE = "__HOST__"
KEY_SEP = "||"

COL_ASSET_ID = "影响资产ID"
COL_CONTAINER = "容器名称"
COL_VULN_NAME = "漏洞名称"

EMPTY_TOKENS = frozenset({"", "-", "nan", "none", "null"})

# 表头别名 -> 逻辑字段（中文 + 英文内部字段名）
LABEL_ALIASES: dict[str, str] = {
    "影响资产ID": "asset_id",
    "影响资产ID ": "asset_id",
    "容器名称": "container_name",
    "漏洞名称": "vuln_name",
    # 英文内部字段名（平台适配器解析后直接入库的列名）
    "asset_id": "asset_id",
    "container_name": "container_name",
    "vuln_name": "vuln_name",
}


def norm_token(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if text.lower() in EMPTY_TOKENS:
        return ""
    return text


def normalize_scope(container_name: Any) -> str:
    scope = norm_token(container_name)
    return scope if scope else HOST_SCOPE


def build_compare_key(asset_id: Any, container_name: Any, vuln_name: Any) -> str:
    """人类可读的固定比对键。"""
    return KEY_SEP.join(
        [
            norm_token(asset_id),
            normalize_scope(container_name),
            norm_token(vuln_name),
        ]
    )


def build_fingerprint(asset_id: Any, container_name: Any, vuln_name: Any) -> str:
    """SHA-256 数据指纹（入库 _fingerprint / identity_key）。"""
    key = build_compare_key(asset_id, container_name, vuln_name)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _resolve_triple_from_record(record: dict) -> tuple[str, str, str]:
    asset = norm_token(record.get("asset_id"))
    container = record.get("container_name")
    vuln_name = norm_token(record.get("vuln_name"))
    if not asset or not vuln_name:
        for label, field in LABEL_ALIASES.items():
            if field == "asset_id" and not asset:
                asset = norm_token(record.get(label))
            elif field == "container_name" and container is None:
                container = record.get(label)
            elif field == "vuln_name" and not vuln_name:
                vuln_name = norm_token(record.get(label))
    return asset, container, vuln_name


def compute_fingerprint_from_record(record: dict) -> str:
    asset, container, vuln_name = _resolve_triple_from_record(record)
    return build_fingerprint(asset, container, vuln_name)


def compute_compare_key_from_record(record: dict) -> str:
    asset, container, vuln_name = _resolve_triple_from_record(record)
    return build_compare_key(asset, container, vuln_name)


def _label_to_col_key(columns: list[dict]) -> dict[str, str]:
    m: dict[str, str] = {}
    for col in columns:
        m[col["label"].strip()] = col["key"]
        m[col["label"]] = col["key"]
    return m


def _get_by_labels(row: dict[str, str], label_map: dict[str, str], *labels: str) -> Any:
    for label in labels:
        key = label_map.get(label) or label_map.get(label.strip())
        if key and key in row:
            return row.get(key)
    return None


def compute_fingerprint_from_row(row: dict[str, str], columns: list[dict]) -> str:
    label_map = _label_to_col_key(columns)
    asset = _get_by_labels(row, label_map, COL_ASSET_ID, "影响资产ID ", "asset_id")
    container = _get_by_labels(row, label_map, COL_CONTAINER, "container_name")
    vuln_name = _get_by_labels(row, label_map, COL_VULN_NAME, "vuln_name")
    return build_fingerprint(asset, container, vuln_name)


def compute_compare_key_from_row(row: dict[str, str], columns: list[dict]) -> str:
    label_map = _label_to_col_key(columns)
    asset = _get_by_labels(row, label_map, COL_ASSET_ID, "影响资产ID ", "asset_id")
    container = _get_by_labels(row, label_map, COL_CONTAINER, "container_name")
    vuln_name = _get_by_labels(row, label_map, COL_VULN_NAME, "vuln_name")
    return build_compare_key(asset, container, vuln_name)


def compute_fingerprint_from_vuln(vuln) -> str:
    return compute_fingerprint_from_record(
        {
            "asset_id": getattr(vuln, "asset_id", None),
            "container_name": getattr(vuln, "container_name", None),
            "vuln_name": getattr(vuln, "vuln_name", None),
        }
    )


# 兼容旧调用名
def compute_match_key_from_record(record: dict) -> str:
    return compute_fingerprint_from_record(record)


def compute_match_key_from_row(row: dict[str, str], columns: list[dict]) -> str:
    return compute_fingerprint_from_row(row, columns)


def compute_match_key_from_vuln(vuln) -> str:
    return compute_fingerprint_from_vuln(vuln)


def infer_column_key_for_label(label: str, existing_keys: set[str]) -> str:
    """为自定义列生成安全 SQL 列名。"""
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", label.strip().lower()).strip("_")
    if not slug or slug[0].isdigit():
        slug = "custom"
    base = f"u_{slug}"[:48]
    key = base
    n = 0
    while key in existing_keys:
        n += 1
        key = f"{base}_{n}"
    return key
