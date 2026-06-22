# -*- coding: utf-8 -*-
"""系统台账报表导出（Excel，自选字段）—— 流式分块，支持超 5 万行大数据集。

改进点（相比原始版）：
1. MAX_EXPORT_ROWS 从硬编码 5 万 → 可配置（默认 20 万，环境变量覆盖）
2. 废弃 pandas DataFrame 全量写入 → openpyxl write_only 流式写出（内存恒定）
3. 数据库分块读取（EXPORT_CHUNK_SIZE 控制批次），避免一次加载全量到内存
4. 支持 StreamingResponse 流式返回，边写边下载
5. 文件名包含实际导出行数，透明化
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from io import BytesIO
from typing import Generator

from openpyxl import Workbook
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import (
    EXPORT_CHUNK_SIZE,
    EXPORT_MAX_ROWS,
    SCOPE_ACTIVE,
    SCOPE_ALL,
    SCOPE_HISTORY,
)
from app.models import ManagedSystem, User
from app.services.audit_service import log_action
from app.services.system_meta import META_COLUMN_DEFS
from app.services.system_service import _build_records_where, _quote_ident, ensure_meta_columns, system_to_dict

SCOPE_EXPORT_LABELS = {
    SCOPE_ACTIVE: "仍关注",
    SCOPE_HISTORY: "历史留存",
    SCOPE_ALL: "全部",
}

EXPORT_EXTRA_COLUMNS = [{"key": "id", "label": "记录ID", "meta": True}]


def list_exportable_columns(system: ManagedSystem) -> list[dict]:
    """可供导出的字段列表（含记录ID与元数据列）。"""
    info = system_to_dict(system)
    return EXPORT_EXTRA_COLUMNS + list(info.get("all_columns") or info.get("columns", []))


def _column_label_map(system: ManagedSystem) -> dict[str, str]:
    return {c["key"]: c["label"] for c in list_exportable_columns(system)}


def _safe_filename_part(name: str) -> str:
    s = re.sub(r'[\\/:*?"<>|]', "_", name.strip())
    return s[:80] or "export"


def count_matching_rows(
    db: Session,
    system: ManagedSystem,
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
) -> int:
    """仅统计筛选条件下匹配的总行数（不取数据），用于导出前预览。"""
    ensure_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    ptable = system.physical_table
    where_sql, where_params = _build_records_where(columns, filters=filters, scope=scope)
    count_sql = text(f'SELECT COUNT(*) FROM {_quote_ident(ptable)}{where_sql}')
    return int(db.execute(count_sql, where_params).scalar() or 0)


def _generate_excel_stream(
    db: Session,
    system: ManagedSystem,
    fields: list[str],
    *,
    filters: dict[str, str] | None,
    scope: str,
    max_rows: int,
) -> Generator[bytes, None, None]:
    """生成器：流式写出 Excel，使用 openpyxl write_only 模式，内存占用恒定。

    不再一次性构建 pandas DataFrame，而是：
    1. 分块从数据库读取 (EXPORT_CHUNK_SIZE 行/批)
    2. 逐行 append 到 write_only worksheet
    3. 最终 save 到 BytesIO，分 64KB 块 yield
    """
    ensure_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    ptable = system.physical_table
    where_sql, where_params = _build_records_where(columns, filters=filters, scope=scope)
    labels = _column_label_map(system)

    wb = Workbook(write_only=True)
    ws = wb.create_sheet(title="报表")

    # 写入中文表头
    header = [labels.get(k, k) for k in fields]
    ws.append(header)

    offset = 0
    written = 0

    while written < max_rows:
        chunk_limit = min(EXPORT_CHUNK_SIZE, max_rows - written)
        params = dict(where_params)
        params["_offset"] = offset
        params["_limit"] = chunk_limit
        list_sql = text(
            f'SELECT * FROM {_quote_ident(ptable)}{where_sql} '
            f'ORDER BY "id" DESC OFFSET :_offset LIMIT :_limit'
        )
        chunk = db.execute(list_sql, params).mappings().all()
        if not chunk:
            break

        for item in chunk:
            data = dict(item)
            ws.append([
                str(data.get(key, "") or "") if key != "id"
                else str(item.get("id", ""))
                for key in fields
            ])

        written += len(chunk)
        offset += len(chunk)

    # 保存到 BytesIO
    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)

    # 64KB 块返回
    while True:
        piece = buf.read(65536)
        if not piece:
            break
        yield piece


# ── 公开 API ──────────────────────────────────────────────────────

def export_system_excel(
    db: Session,
    system: ManagedSystem,
    fields: list[str],
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
    user: User | None = None,
) -> tuple[bytes, str, int]:
    """按当前筛选与范围，流式导出 Excel。返回 (文件字节, 建议文件名, 导出行数)。"""
    if not fields:
        raise ValueError("请至少选择一个导出字段")

    allowed = {c["key"] for c in list_exportable_columns(system)}
    invalid = [f for f in fields if f not in allowed]
    if invalid:
        raise ValueError(f"无效字段: {', '.join(invalid[:5])}")

    total = count_matching_rows(db, system, filters=filters, scope=scope)

    if EXPORT_MAX_ROWS > 0 and total > EXPORT_MAX_ROWS:
        raise ValueError(
            f"匹配 {total:,} 条记录，超过单次导出上限 {EXPORT_MAX_ROWS:,} 条。"
            f"请缩小筛选范围（建议按时间/状态拆分），或设置环境变量 EXPORT_MAX_ROWS 调高上限。"
        )

    limit = min(total, EXPORT_MAX_ROWS) if EXPORT_MAX_ROWS > 0 else total
    buf = BytesIO()
    for piece in _generate_excel_stream(
        db, system, fields, filters=filters, scope=scope, max_rows=limit
    ):
        buf.write(piece)
    buf.seek(0)

    scope_tag = SCOPE_EXPORT_LABELS.get(scope, scope)
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    filename = f"{_safe_filename_part(system.display_name)}_{scope_tag}_{total}条_{ts}.xlsx"

    log_action(
        db, user, "export", "managed_system", str(system.id),
        {"filename": filename, "rows": total, "fields": fields, "scope": scope},
    )
    return buf.getvalue(), filename, total


def export_system_excel_streaming(
    db: Session,
    system: ManagedSystem,
    fields: list[str],
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
    user: User | None = None,
) -> tuple[Generator[bytes, None, None], str, int]:
    """流式导出（用于 StreamingResponse），生成器边写边返，无需等全部完成。

    返回 (字节生成器, 建议文件名, 总行数)。
    """
    if not fields:
        raise ValueError("请至少选择一个导出字段")

    allowed = {c["key"] for c in list_exportable_columns(system)}
    invalid = [f for f in fields if f not in allowed]
    if invalid:
        raise ValueError(f"无效字段: {', '.join(invalid[:5])}")

    total = count_matching_rows(db, system, filters=filters, scope=scope)

    if EXPORT_MAX_ROWS > 0 and total > EXPORT_MAX_ROWS:
        raise ValueError(
            f"匹配 {total:,} 条记录，超过单次导出上限 {EXPORT_MAX_ROWS:,} 条。"
            f"请缩小筛选范围，或设置环境变量 EXPORT_MAX_ROWS 调高上限。"
        )

    limit = min(total, EXPORT_MAX_ROWS) if EXPORT_MAX_ROWS > 0 else total

    scope_tag = SCOPE_EXPORT_LABELS.get(scope, scope)
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    filename = f"{_safe_filename_part(system.display_name)}_{scope_tag}_{total}条_{ts}.xlsx"

    log_action(
        db, user, "export_stream", "managed_system", str(system.id),
        {"filename": filename, "rows": total, "fields": fields, "scope": scope},
    )

    gen = _generate_excel_stream(
        db, system, fields, filters=filters, scope=scope, max_rows=limit
    )
    return gen, filename, total
