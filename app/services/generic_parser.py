# -*- coding: utf-8 -*-
"""从任意 Excel 首行表头解析数据，用于系统初始化。"""
from __future__ import annotations

import re
from io import BytesIO
from typing import Any

import pandas as pd

from app.column_types import infer_sql_type_for_label

MAX_COLUMNS = 120


def _cell_str(val: Any) -> str:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return ""
    if isinstance(val, pd.Timestamp):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    return str(val).strip()


def infer_column_key(index: int, header: str) -> str:
    """生成安全的 SQL 列名，保留原始表头在 metadata 中。"""
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", header.strip().lower()).strip("_")
    if not slug or slug[0].isdigit():
        slug = f"col_{index}"
    slug = slug[:48]
    return f"c{index:03d}_{slug}"


def parse_excel_generic(content: bytes) -> tuple[list[dict], list[dict]]:
    """
    解析 Excel，返回 (columns, rows)。
    columns: [{key, label, sql_type}]
    rows: [{key: value, ...}]
    """
    df = pd.read_excel(BytesIO(content))
    if df.empty or len(df.columns) == 0:
        raise ValueError("Excel 为空或没有表头")

    headers = [str(c).strip() for c in df.columns]
    if len(headers) > MAX_COLUMNS:
        raise ValueError(f"列数超过上限 {MAX_COLUMNS}")

    columns: list[dict] = []
    seen_keys: set[str] = set()
    for i, header in enumerate(headers):
        label = header or f"列{i + 1}"
        key = infer_column_key(i, label)
        while key in seen_keys:
            key = f"{key}_{i}"
        seen_keys.add(key)
        max_len = 0
        for val in df.iloc[:, i]:
            max_len = max(max_len, len(_cell_str(val)))
        sql_type = infer_sql_type_for_label(label, max_len)
        columns.append({"key": key, "label": label, "sql_type": sql_type})

    rows: list[dict] = []
    for _, row in df.iterrows():
        record: dict[str, str] = {}
        for idx, col in enumerate(columns):
            record[col["key"]] = _cell_str(row.iloc[idx])
        rows.append(record)

    return columns, rows
