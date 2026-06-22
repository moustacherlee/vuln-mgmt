# -*- coding: utf-8 -*-
"""动态系统表元数据列（指纹、状态等）。

指纹算法完全由平台适配器定义，不再有通用回退。
"""
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import STATUS_OPEN
from app.models import ManagedSystem

if TYPE_CHECKING:
    from app.platforms.base import BasePlatform


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'

META_COLUMN_DEFS: list[dict] = [
    {"key": "_fingerprint", "label": "数据指纹", "meta": True, "readonly": True},
    {"key": "_compare_key", "label": "比对键", "meta": True, "readonly": True},
    {"key": "_status", "label": "台账状态", "meta": True},
    {"key": "_closed_at", "label": "关闭时间", "meta": True, "readonly": True},
]

META_FILTER_KEYS = {c["key"] for c in META_COLUMN_DEFS}

# 允许在界面手工编辑的元数据列
META_EDITABLE_KEYS = frozenset({"_status"})


def _get_platform(system: ManagedSystem) -> "BasePlatform | None":
    """获取系统绑定的平台适配器。"""
    if not system.platform_slug:
        return None
    from app.platforms import registry
    return registry.get(system.platform_slug)


def meta_columns_for_ui() -> list[dict]:
    return [dict(c) for c in META_COLUMN_DEFS]


def ensure_meta_columns(db: Session, system: ManagedSystem) -> None:
    ptable = system.physical_table
    stmts = (
        f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS "_fingerprint" VARCHAR(64)',
        f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS "_compare_key" VARCHAR(512)',
        f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS "_identity_key" VARCHAR(64)',
        f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS "_status" VARCHAR(64) DEFAULT \'{STATUS_OPEN}\'',
        f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS "_closed_at" VARCHAR(32)',
    )
    for stmt in stmts:
        db.execute(text(stmt))

    # ── 业务索引（CREATE INDEX IF NOT EXISTS 幂等）──
    idx_stmts = (
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_fingerprint ON {_quote_ident(ptable)} ("_fingerprint")',
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_identity_key ON {_quote_ident(ptable)} ("_identity_key")',
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_status_active ON {_quote_ident(ptable)} ("_status") '
        f'WHERE "_status" IS NULL OR "_status" NOT IN (\'Closed\', \'例外的\', \'已忽略\')',
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_compare_key ON {_quote_ident(ptable)} ("_compare_key")',
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_created_at ON {_quote_ident(ptable)} ("_created_at" DESC)',
    )
    for stmt in idx_stmts:
        db.execute(text(stmt))
    db.commit()


def recompute_row_fingerprint(
    db: Session,
    system: ManagedSystem,
    row_id: int,
    row_data: dict[str, str],
    *,
    platform: "BasePlatform | None" = None,
) -> None:
    """重算单行指纹（用于手动编辑后）。"""
    columns = json.loads(system.columns_json)
    _platform = platform or _get_platform(system)

    if _platform is not None:
        fp = _platform.compute_identity_key_from_row(row_data, columns)
    else:
        # 无平台绑定的旧系统：fallback 到 business_key 通用算法（仅兼容）
        from app.business_key import compute_fingerprint_from_row
        fp = compute_fingerprint_from_row(row_data, columns)

    ck = fp
    ptable = system.physical_table
    db.execute(
        text(
            f'UPDATE {_quote_ident(ptable)} SET "_fingerprint" = :fp, "_compare_key" = :ck, '
            f'"_identity_key" = :fp WHERE "id" = :id'
        ),
        {"fp": fp, "ck": ck, "id": row_id},
    )


def backfill_fingerprints(
    db: Session,
    system: ManagedSystem,
    *,
    platform: "BasePlatform | None" = None,
) -> int:
    """回填所有行的指纹元数据列（批量 UPDATE 版本）。

    指纹算法来源：
    1. 传入了 platform → 使用该平台的 compute_identity_key_from_row
    2. 系统已绑定 platform_slug → 自动获取平台适配器
    3. 以上皆无 → 回退到 business_key 通用算法（仅兼容旧数据）

    优化：收集需要更新的行，每 500 行批量执行一次 UPDATE（使用 VALUES 子句），
    避免逐行 UPDATE 导致的 N 次数据库往返。
    """
    ensure_meta_columns(db, system)
    db.commit()

    columns = json.loads(system.columns_json)
    data_keys = [c["key"] for c in columns]
    _platform = platform or _get_platform(system)

    ptable = system.physical_table
    rows = db.execute(text(f'SELECT "id", * FROM {_quote_ident(ptable)}')).mappings().all()

    updated = 0
    batch: list[tuple[int, str, str]] = []  # [(id, fingerprint, compare_key), ...]
    BATCH_SIZE = 500

    def _flush_batch() -> None:
        """将收集的待更新行批量写入数据库。"""
        nonlocal updated
        if not batch:
            return
        # 使用 VALUES 子句批量更新：单条 SQL 更新多行
        values_parts = []
        params: dict[str, Any] = {}
        for i, (rid, fp, ck) in enumerate(batch):
            values_parts.append(f"(:id_{i}, :fp_{i}, :ck_{i})")
            params[f"id_{i}"] = rid
            params[f"fp_{i}"] = fp
            params[f"ck_{i}"] = ck
        values_sql = ", ".join(values_parts)
        db.execute(
            text(
                f'UPDATE {_quote_ident(ptable)} AS t SET '
                f'"_fingerprint" = v.fp, "_compare_key" = v.ck, "_identity_key" = v.fp '
                f'FROM (VALUES {values_sql}) AS v(id, fp, ck) '
                f'WHERE t."id" = v.id'
            ),
            params,
        )
        updated += len(batch)
        batch.clear()

    for r in rows:
        row_data = {k: r.get(k) for k in data_keys}

        if _platform is not None:
            fp = _platform.compute_identity_key_from_row(row_data, columns)
        else:
            from app.business_key import compute_fingerprint_from_row
            fp = compute_fingerprint_from_row(row_data, columns)

        ck = fp
        if (r.get("_fingerprint") or "").strip() != fp or (r.get("_compare_key") or "").strip() != ck:
            batch.append((int(r["id"]), fp, ck))
            if len(batch) >= BATCH_SIZE:
                _flush_batch()

    _flush_batch()  # 处理剩余批次
    if updated:
        db.commit()
    return updated
