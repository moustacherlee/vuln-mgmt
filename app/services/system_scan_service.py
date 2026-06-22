# -*- coding: utf-8 -*-
"""按系统物理表执行扫描导入、指纹比对与 A=B 对账。"""
from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import RECONCILE_EXCLUDE_STATUSES, STATUS_CLOSED, STATUS_NEW
from app.identity import compute_identity_key, identity_key_hash
from app.models import ImportBatch, ManagedSystem, User
from app.parser import make_business_key, parse_excel
from app.services.audit_service import log_action
from app.services.system_column_map import (
    build_field_column_map,
    parser_record_to_row_patch,
    row_values_to_identity_data,
)
from app.services.system_service import _quote_ident, get_system_by_slug

META_COLUMNS: tuple[tuple[str, str], ...] = (
    ("_identity_key", "VARCHAR(64)"),
    ("_business_key", "VARCHAR(512)"),
    ("_status", "VARCHAR(64)"),
    ("_closed_at", "VARCHAR(32)"),
    ("_remark", "TEXT"),
    ("_assignee", "VARCHAR(64)"),
    ("_priority", "VARCHAR(16)"),
)


def meta_column_defs() -> list[str]:
    defs = []
    for name, sql_type in META_COLUMNS:
        if name == "_status":
            defs.append(f'{_quote_ident(name)} {sql_type} DEFAULT \'新增的\'')
        else:
            defs.append(f"{_quote_ident(name)} {sql_type}")
    return defs


def ensure_system_meta_columns(db: Session, system: ManagedSystem) -> None:
    ptable = system.physical_table
    existing = {
        row[0]
        for row in db.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = :t"
            ),
            {"t": ptable.replace('"', "")},
        )
    }

    for name, sql_type in META_COLUMNS:
        if name in existing:
            continue
        default = " DEFAULT '新增的'" if name == "_status" else ""
        db.execute(text(f"ALTER TABLE {_quote_ident(ptable)} ADD COLUMN {_quote_ident(name)} {sql_type}{default}"))
    db.commit()


def _allocate_business_key(
    db: Session,
    system: ManagedSystem,
    record: dict,
    allocated: set[str],
) -> str:
    ptable = system.physical_table
    source_id = (record.get("source_vuln_id") or "").strip()
    if source_id:
        candidate = make_business_key(source_id)
        if candidate not in allocated:
            taken = db.execute(
                text(f'SELECT id FROM {_quote_ident(ptable)} WHERE {_quote_ident("_business_key")} = :k LIMIT 1'),
                {"k": candidate},
            ).first()
            if not taken:
                allocated.add(candidate)
                return candidate
    key = f"row:{uuid.uuid4().hex}"
    allocated.add(key)
    return key


def _fetch_rows(db: Session, system: ManagedSystem, *, active_only: bool = False) -> list[dict]:
    ptable = system.physical_table
    where = ""
    if active_only:
        excluded = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
        where = f" WHERE COALESCE({_quote_ident('_status')}, '新增的') NOT IN ({excluded})"
    rows = db.execute(text(f"SELECT * FROM {_quote_ident(ptable)}{where}")).mappings().all()
    return [dict(r) for r in rows]


def _row_identity(row: dict, field_map: dict[str, str]) -> str:
    stored = row.get("_identity_key")
    if stored:
        return str(stored)
    raw = compute_identity_key(row_values_to_identity_data(row, field_map))
    return identity_key_hash(raw)


def backfill_system_meta(db: Session, system: ManagedSystem) -> int:
    ensure_system_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    field_map = build_field_column_map(columns)
    if not field_map:
        return 0
    ptable = system.physical_table
    updated = 0
    for row in _fetch_rows(db, system):
        if row.get("_identity_key") and row.get("_business_key"):
            continue
        identity_data = row_values_to_identity_data(row, field_map)
        ik = identity_key_hash(compute_identity_key(identity_data))
        bk = row.get("_business_key") or _allocate_business_key(
            db, system, identity_data, set()
        )
        status = row.get("_status") or STATUS_NEW
        db.execute(
            text(
                f"UPDATE {_quote_ident(ptable)} SET "
                f"{_quote_ident('_identity_key')} = :ik, "
                f"{_quote_ident('_business_key')} = :bk, "
                f"{_quote_ident('_status')} = :st "
                f"WHERE id = :id"
            ),
            {"ik": ik, "bk": bk, "st": status, "id": row["id"]},
        )
        updated += 1
    db.commit()
    return updated


def _insert_row(
    db: Session,
    system: ManagedSystem,
    field_map: dict[str, str],
    record: dict,
    *,
    identity_key: str,
    business_key: str,
    status: str = STATUS_NEW,
) -> int:
    ptable = system.physical_table
    patch = parser_record_to_row_patch(record, field_map)
    cols = list(patch.keys()) + ["_identity_key", "_business_key", "_status"]
    vals = list(patch.values()) + [identity_key, business_key, status]
    quoted = ", ".join(_quote_ident(c) for c in cols)
    placeholders = ", ".join(f":p{i}" for i in range(len(cols)))
    params = {f"p{i}": v for i, v in enumerate(vals)}
    sql = text(
        f'INSERT INTO {_quote_ident(ptable)} ({quoted}) VALUES ({placeholders}) RETURNING "id"'
    )
    rid = db.execute(sql, params).scalar()
    return int(rid)


def _update_row(db: Session, system: ManagedSystem, row_id: int, patch: dict[str, Any]) -> None:
    if not patch:
        return
    ptable = system.physical_table
    sets = ", ".join(f"{_quote_ident(k)} = :{k}" for k in patch)
    patch["_updated_at"] = datetime.utcnow()
    sets += f', {_quote_ident("_updated_at")} = :_updated_at'
    params = dict(patch)
    params["id"] = row_id
    db.execute(text(f"UPDATE {_quote_ident(ptable)} SET {sets} WHERE id = :id"), params)


def sync_system_import(db: Session, system: ManagedSystem, records: list[dict]) -> dict[str, int]:
    ensure_system_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    field_map = build_field_column_map(columns)
    if "source_vuln_id" not in field_map and "cve_number" not in field_map:
        raise ValueError("该系统表头缺少扫描对账所需列（至少需「漏洞ID」或「CVE编号」）")

    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    stats = {"new_added": 0, "unchanged": 0, "reopened": 0, "closed": 0}
    file_identities: set[str] = set()

    active_by_identity: dict[str, list[dict]] = defaultdict(list)
    for row in _fetch_rows(db, system, active_only=True):
        ik = _row_identity(row, field_map)
        active_by_identity[ik].append(row)

    historical_identities: set[str] = set()
    for row in _fetch_rows(db, system):
        st = row.get("_status") or STATUS_NEW
        if st in RECONCILE_EXCLUDE_STATUSES:
            historical_identities.add(_row_identity(row, field_map))

    matched_ids: set[int] = set()
    allocated_keys: set[str] = set()

    for record in records:
        ik = record.get("identity_key") or identity_key_hash(compute_identity_key(record))
        file_identities.add(ik)

        candidates = [
            r for r in active_by_identity.get(ik, []) if r["id"] not in matched_ids
        ]
        if candidates:
            row = sorted(candidates, key=lambda r: r.get("_updated_at") or r.get("_created_at"), reverse=True)[0]
            patch = parser_record_to_row_patch(record, field_map)
            new_id = (record.get("source_vuln_id") or "").strip()
            if new_id and field_map.get("source_vuln_id"):
                patch[field_map["source_vuln_id"]] = new_id
            patch["_identity_key"] = ik
            _update_row(db, system, row["id"], patch)
            matched_ids.add(row["id"])
            stats["unchanged"] += 1
            continue

        bk = _allocate_business_key(db, system, record, allocated_keys)
        rid = _insert_row(db, system, field_map, record, identity_key=ik, business_key=bk)
        new_row = {"id": rid, "_identity_key": ik, "_status": STATUS_NEW}
        active_by_identity[ik].append(new_row)
        matched_ids.add(rid)
        if ik in historical_identities:
            stats["reopened"] += 1
        else:
            stats["new_added"] += 1

    for row in _fetch_rows(db, system, active_only=True):
        if row["id"] in matched_ids:
            continue
        ik = _row_identity(row, field_map)
        if ik not in file_identities:
            _update_row(
                db,
                system,
                row["id"],
                {"_status": STATUS_CLOSED, "_closed_at": now},
            )
            stats["closed"] += 1

    db.commit()
    stats["still_active"] = count_system_active(db, system)
    return stats


def count_system_active(db: Session, system: ManagedSystem) -> int:
    ptable = system.physical_table
    excluded = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
    sql = text(
        f"SELECT COUNT(*) FROM {_quote_ident(ptable)} "
        f"WHERE COALESCE({_quote_ident('_status')}, '新增的') NOT IN ({excluded})"
    )
    return int(db.execute(sql).scalar() or 0)


def run_system_import_batch(
    db: Session,
    system: ManagedSystem,
    batch_id: str,
    records: list[dict],
    raw_count: int,
) -> ImportBatch:
    batch = db.query(ImportBatch).filter(ImportBatch.id == batch_id).first()
    if not batch:
        raise ValueError("导入批次不存在")
    batch.status = "running"
    batch.system_id = system.id
    db.commit()

    try:
        stats = sync_system_import(db, system, records)
        result_a = len(records)
        result_b = stats["still_active"]
        diff = result_a - result_b
        ok = diff == 0

        batch.status = "done"
        batch.total_in_file = raw_count
        batch.new_added = stats["new_added"]
        batch.closed = stats["closed"]
        batch.unchanged = stats["unchanged"]
        batch.reopened = stats["reopened"]
        batch.still_active = result_b
        batch.reconcile_ok = ok
        batch.reconcile_diff = diff
        batch.reconcile_message = (
            f"对账通过：平台导出 A={result_a}，库表 {system.physical_table} 台账 B={result_b}，A=B。"
            if ok
            else f"对账未通过：A={result_a}，B={result_b}，差 {diff:+d}（排除 Closed / 例外的）。"
        )
        batch.finished_at = datetime.utcnow()
        batch.error_message = None
        system.row_count = int(
            db.execute(text(f'SELECT COUNT(*) FROM {_quote_ident(system.physical_table)}')).scalar() or 0
        )
        db.commit()
    except Exception as e:
        db.rollback()
        batch = db.query(ImportBatch).filter(ImportBatch.id == batch_id).first()
        if batch:
            batch.status = "failed"
            batch.error_message = str(e)
            batch.finished_at = datetime.utcnow()
            db.commit()
        raise

    db.refresh(batch)
    return batch


def create_system_import_batch(db: Session, filename: str, system: ManagedSystem, user: User | None) -> ImportBatch:
    batch = ImportBatch(filename=filename, system_id=system.id, created_by_id=user.id if user else None)
    db.add(batch)
    db.commit()
    db.refresh(batch)
    return batch


def scan_record_to_view(row: dict, field_map: dict[str, str]) -> dict:
    """转为扫描对账列表项（固定字段 + 原始 data）。"""
    from app.parser import extract_cve_base, extract_path, extract_software

    item: dict[str, Any] = {
        "id": row["id"],
        "status": row.get("_status") or STATUS_NEW,
        "remark": row.get("_remark"),
        "assignee": row.get("_assignee"),
        "priority": row.get("_priority"),
        "closed_at": row.get("_closed_at"),
    }
    data = {}
    for field, col_key in field_map.items():
        val = row.get(col_key)
        data[field] = val
        item[field] = val

    desc = item.get("vuln_description") or ""
    if desc and not item.get("software"):
        item["software"] = extract_software(desc)
    if desc and not item.get("jar_path"):
        item["jar_path"] = extract_path(desc)
    cve = item.get("cve_number")
    if cve and not item.get("cve_base"):
        item["cve_base"] = extract_cve_base(cve)

    item["data"] = {k: row.get(k) for k in row if not k.startswith("_") and k not in ("id",)}
    return item


def list_scan_records(
    db: Session,
    system: ManagedSystem,
    *,
    scope: str,
    filters: dict[str, str] | None = None,
    skip: int = 0,
    limit: int = 50,
) -> tuple[list[dict], int]:
    from app.config import SCOPE_ACTIVE, SCOPE_HISTORY

    ensure_system_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    field_map = build_field_column_map(columns)
    ptable = system.physical_table

    where_parts: list[str] = []
    params: dict[str, Any] = {"skip": skip, "limit": limit}

    if scope == SCOPE_ACTIVE:
        excluded = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
        where_parts.append(f"COALESCE({_quote_ident('_status')}, '新增的') NOT IN ({excluded})")
    elif scope == SCOPE_HISTORY:
        included = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
        where_parts.append(f"COALESCE({_quote_ident('_status')}, '新增的') IN ({included})")

    for i, (key, val) in enumerate((filters or {}).items()):
        if not str(val).strip():
            continue
        if key in ("status", "assignee", "priority", "remark"):
            col = f"_{key}" if key != "status" else "_status"
            pname = f"f{i}"
            where_parts.append(f"{_quote_ident(col)} ILIKE :{pname}")
            params[pname] = f"%{str(val).strip()}%"
            continue
        col_key = field_map.get(key)
        if col_key:
            pname = f"f{i}"
            where_parts.append(f"{_quote_ident(col_key)} ILIKE :{pname}")
            params[pname] = f"%{str(val).strip()}%"

    where_sql = f" WHERE {' AND '.join(where_parts)}" if where_parts else ""
    count_params = {k: v for k, v in params.items() if k not in ("skip", "limit")}
    total = db.execute(
        text(f"SELECT COUNT(*) FROM {_quote_ident(ptable)}{where_sql}"), count_params
    ).scalar() or 0

    rows = db.execute(
        text(f"SELECT * FROM {_quote_ident(ptable)}{where_sql} ORDER BY id DESC OFFSET :skip LIMIT :limit"),
        params,
    ).mappings().all()
    items = [scan_record_to_view(dict(r), field_map) for r in rows]
    return items, int(total)


def get_system_scan_stats(db: Session, system: ManagedSystem) -> dict:
    ptable = system.physical_table
    excluded = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
    total = int(db.execute(text(f"SELECT COUNT(*) FROM {_quote_ident(ptable)}")).scalar() or 0)
    active = count_system_active(db, system)
    history = total - active
    by_status_rows = db.execute(
        text(
            f"SELECT COALESCE({_quote_ident('_status')}, '新增的') AS st, COUNT(*) "
            f"FROM {_quote_ident(ptable)} GROUP BY st"
        )
    ).all()
    by_status = {str(r[0]): int(r[1]) for r in by_status_rows}
    return {
        "total": total,
        "active_total": active,
        "new_count": by_status.get(STATUS_NEW, 0),
        "open_count": max(0, active - by_status.get(STATUS_NEW, 0)),
        "history_total": history,
        "by_status": by_status,
        "physical_table": system.physical_table,
        "display_name": system.display_name,
    }
