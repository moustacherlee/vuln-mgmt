# -*- coding: utf-8 -*-
"""报表导回：在导出行基础上补充/更新列信息（非扫描对账）。

- 必须有「记录ID」，且仅更新库中已存在的行
- 不新增行、不删除行
- Excel 新表头 → 自动在库表新增列
- 单元格为空则不覆盖该字段（保留库内原值）
"""
from __future__ import annotations

import json
from datetime import datetime
from io import BytesIO
from typing import Any

import pandas as pd
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.business_key import COL_ASSET_ID, COL_CONTAINER, COL_VULN_NAME
from app.column_types import infer_sql_type_for_label
from app.models import ManagedSystem, User
from app.services.audit_service import log_action
from app.services.system_meta import ensure_meta_columns, recompute_row_fingerprint
from app.services.system_service import (
    _quote_ident,
    add_custom_column,
    get_system_by_slug,
)

MAX_REPORT_IMPORT_ROWS = 50_000

ID_HEADER_LABELS = frozenset({"记录ID", "id", "ID"})

SKIP_IMPORT_LABELS = frozenset({"数据指纹", "比对键"})

META_HEADER_TO_KEY = {
    "台账状态": "_status",
    "关闭时间": "_closed_at",
}

RESERVED_SYSTEM_LABELS = frozenset(ID_HEADER_LABELS | SKIP_IMPORT_LABELS | set(META_HEADER_TO_KEY))

_FINGERPRINT_LABELS = frozenset({COL_ASSET_ID, COL_CONTAINER, COL_VULN_NAME, "影响资产ID "})


def _fingerprint_field_keys(columns: list[dict]) -> frozenset[str]:
    """指纹三列在物理表中的 key 集合。"""
    keys: set[str] = set()
    for c in columns:
        if c["label"].strip() in _FINGERPRINT_LABELS or c["label"] in _FINGERPRINT_LABELS:
            keys.add(c["key"])
    return frozenset(keys)


def _cell_str(val: Any) -> str:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return ""
    if isinstance(val, pd.Timestamp):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(val, float) and val == int(val):
        return str(int(val))
    return str(val).strip()


def _parse_record_id(val: Any) -> int | None:
    s = _cell_str(val)
    if not s or s.lower() in ("nan", "none"):
        return None
    try:
        return int(float(s))
    except (ValueError, TypeError):
        return None


def _infer_sql_type(label: str, series: pd.Series) -> str:
    max_len = 0
    for v in series.head(200):
        max_len = max(max_len, len(_cell_str(v)))
    return infer_sql_type_for_label(label, max_len)


def sync_columns_from_excel_headers(
    db: Session,
    system: ManagedSystem,
    headers: list[str],
    df: pd.DataFrame,
    user: User | None,
) -> list[str]:
    columns = json.loads(system.columns_json)
    known_labels = {c["label"].strip() for c in columns}
    known_labels.update(c["label"] for c in columns)
    added: list[str] = []

    for h in headers:
        label = str(h).strip()
        if not label or label in RESERVED_SYSTEM_LABELS:
            continue
        if label in known_labels:
            continue
        sql_type = _infer_sql_type(label, df[h]) if h in df.columns else "TEXT"
        add_custom_column(db, system, label=label, sql_type=sql_type, user=user)
        known_labels.add(label)
        added.append(label)

    return added


def _build_header_maps(system: ManagedSystem) -> tuple[dict[str, str], dict[str, str]]:
    columns = json.loads(system.columns_json)
    label_to_data: dict[str, str] = {}
    for c in columns:
        label_to_data[c["label"].strip()] = c["key"]
        label_to_data[c["label"]] = c["key"]
    label_to_meta: dict[str, str] = dict(META_HEADER_TO_KEY)
    return label_to_data, label_to_meta


def apply_report_import(
    db: Session,
    system: ManagedSystem,
    content: bytes,
    *,
    user: User | None = None,
) -> dict[str, Any]:
    df = pd.read_excel(BytesIO(content))
    if df.empty:
        raise ValueError("Excel 为空")

    df.columns = [str(c).strip() for c in df.columns]
    if len(df) > MAX_REPORT_IMPORT_ROWS:
        raise ValueError(f"行数 {len(df)} 超过上限 {MAX_REPORT_IMPORT_ROWS}")

    id_col = next((c for c in df.columns if c.strip() in ID_HEADER_LABELS), None)
    if not id_col:
        raise ValueError("报表须包含「记录ID」列，且仅用于更新库中已有记录")

    ensure_meta_columns(db, system)
    columns_added = sync_columns_from_excel_headers(db, system, list(df.columns), df, user)
    label_to_data, label_to_meta = _build_header_maps(system)
    db.refresh(system)

    ptable = system.physical_table
    existing_ids = {
        int(r[0])
        for r in db.execute(text(f'SELECT "id" FROM {_quote_ident(ptable)}')).all()
    }

    stats: dict[str, Any] = {
        "total_in_file": len(df),
        "updated": 0,
        "inserted": 0,
        "deleted": 0,
        "columns_added": columns_added,
        "skipped_rows": 0,
        "unknown_ids": 0,
        "missing_ids": 0,
    }

    columns = json.loads(system.columns_json)
    data_keys = [c["key"] for c in columns]
    fingerprint_keys = _fingerprint_field_keys(columns)
    file_ids: set[int] = set()

    for _, row in df.iterrows():
        row_id = _parse_record_id(row[id_col])
        if not row_id:
            stats["skipped_rows"] += 1
            continue
        if row_id not in existing_ids:
            stats["unknown_ids"] += 1
            continue

        file_ids.add(row_id)
        data_payload: dict[str, str] = {}
        meta_patch: dict[str, str] = {}

        for col_name in df.columns:
            label = str(col_name).strip()
            if label in ID_HEADER_LABELS or label in SKIP_IMPORT_LABELS:
                continue
            val = _cell_str(row[col_name])
            if not val:
                continue
            if label in label_to_meta:
                meta_patch[label_to_meta[label]] = val
                continue
            key = label_to_data.get(label)
            if key:
                data_payload[key] = val

        if not data_payload and not meta_patch:
            continue

        old_row = db.execute(
            text(f'SELECT * FROM {_quote_ident(ptable)} WHERE "id" = :id'),
            {"id": row_id},
        ).mappings().first()

        sets = [f'{_quote_ident(k)} = :{k}' for k in data_payload]
        params: dict[str, Any] = dict(data_payload)
        params["id"] = row_id
        if meta_patch.get("_status"):
            sets.append('"_status" = :_status')
            params["_status"] = meta_patch["_status"]
        if meta_patch.get("_closed_at"):
            sets.append('"_closed_at" = :_closed_at')
            params["_closed_at"] = meta_patch["_closed_at"]
        sets.append('"_updated_at" = :now')
        params["now"] = datetime.utcnow()

        db.execute(
            text(f'UPDATE {_quote_ident(ptable)} SET {", ".join(sets)} WHERE "id" = :id'),
            params,
        )

        if data_payload.keys() & fingerprint_keys:
            merged = {k: (_cell_str(old_row.get(k)) if old_row else "") for k in data_keys}
            merged.update(data_payload)
            recompute_row_fingerprint(db, system, row_id, merged)

        stats["updated"] += 1

    stats["missing_ids"] = len(existing_ids - file_ids)
    if stats["unknown_ids"]:
        raise ValueError(
            f"Excel 中有 {stats['unknown_ids']} 条记录ID在库中不存在，已中止（不新增行）。"
            "请使用本系统导出的报表编辑后再导回。"
        )

    system.row_count = len(existing_ids)
    db.commit()
    db.refresh(system)

    log_action(db, user, "report_import", "managed_system", str(system.id), stats)
    stats["row_count"] = system.row_count
    parts = [f"已更新 {stats['updated']} 条"]
    if columns_added:
        parts.append(f"新增列 {len(columns_added)} 个")
    if stats["missing_ids"]:
        parts.append(f"未在文件中的库内记录 {stats['missing_ids']} 条（未改动）")
    stats["message"] = "导回完成：" + "，".join(parts)
    return stats


def run_report_import(
    db: Session,
    system_slug: str,
    content: bytes,
    *,
    user: User | None = None,
) -> dict[str, Any]:
    system = get_system_by_slug(db, system_slug)
    if not system:
        raise ValueError("系统不存在")
    return apply_report_import(db, system, content, user=user)
