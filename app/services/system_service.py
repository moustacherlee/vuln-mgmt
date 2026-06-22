# -*- coding: utf-8 -*-
"""多系统动态表：注册、建表、增删改查。"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import RECONCILE_EXCLUDE_STATUSES, SCOPE_ACTIVE, SCOPE_ALL, SCOPE_HISTORY
from app.models import ManagedSystem, User
from app.services.audit_service import log_action
from app.services.generic_parser import parse_excel_generic
from app.config import STATUS_OPEN
from app.services.system_meta import (
    META_COLUMN_DEFS,
    META_EDITABLE_KEYS,
    META_FILTER_KEYS,
    backfill_fingerprints,
    ensure_meta_columns,
    recompute_row_fingerprint,
)
from app.business_key import infer_column_key_for_label
from app.column_types import LONG_TEXT_LABELS, infer_sql_type_for_label
from typing import Any

TABLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
RESERVED_TABLE_NAMES = {
    "users",
    "vulnerabilities",
    "import_batches",
    "import_staging",
    "audit_logs",
    "custom_field_definitions",
    "custom_field_values",
    "managed_systems",
}


def validate_table_name(name: str) -> str:
    name = name.strip().lower()
    if not TABLE_NAME_RE.match(name):
        raise ValueError("表名须以小写字母开头，仅含小写字母、数字、下划线（最多 63 字符）")
    if name in RESERVED_TABLE_NAMES:
        raise ValueError(f"表名 {name} 为系统保留")
    return name


def physical_table(table_name: str) -> str:
    return f"sys_{table_name}"


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def get_system_by_slug(db: Session, slug: str) -> ManagedSystem | None:
    return db.query(ManagedSystem).filter(ManagedSystem.slug == slug, ManagedSystem.is_active.is_(True)).first()


def list_systems(db: Session) -> list[ManagedSystem]:
    return db.query(ManagedSystem).filter(ManagedSystem.is_active.is_(True)).order_by(ManagedSystem.created_at).all()


FILTER_ORDER_MODES = frozenset({"system", "scanner"})


def _load_filter_order(row: ManagedSystem) -> dict[str, list[str]]:
    if not row.filter_order_json:
        return {"system": [], "scanner": []}
    try:
        data = json.loads(row.filter_order_json)
    except json.JSONDecodeError:
        return {"system": [], "scanner": []}
    if not isinstance(data, dict):
        return {"system": [], "scanner": []}
    return {
        "system": [str(k) for k in data.get("system", []) if k],
        "scanner": [str(k) for k in data.get("scanner", []) if k],
    }


def apply_filter_column_order(columns: list[dict], order: list[str] | None) -> list[dict]:
    if not order:
        return columns
    rank = {k: i for i, k in enumerate(order)}
    indexed = list(enumerate(columns))
    indexed.sort(key=lambda ic: (rank.get(ic[1]["key"], 10_000 + ic[0])))
    return [c for _, c in indexed]


def system_to_dict(row: ManagedSystem) -> dict:
    cols = json.loads(row.columns_json)
    meta = [{"key": m["key"], "label": m["label"], "meta": True, "readonly": m.get("readonly", False)} for m in META_COLUMN_DEFS]

    # 解析平台信息
    platform_slug = getattr(row, "platform_slug", None) or None
    platform_name = None
    if platform_slug:
        from app.platforms import registry
        p = registry.get(platform_slug)
        if p:
            platform_name = p.platform_name

    return {
        "id": row.id,
        "slug": row.slug,
        "display_name": row.display_name,
        "table_name": row.table_name,
        "physical_table": row.physical_table,
        "columns": cols,
        "meta_columns": meta,
        "all_columns": cols + meta,
        "filter_order": _load_filter_order(row),
        "row_count": row.row_count,
        "init_filename": row.init_filename,
        "platform_slug": platform_slug,
        "platform_name": platform_name,
        "created_at": row.created_at,
    }


def _create_physical_table(conn, table_name: str, columns: list[dict]) -> None:
    ptable = physical_table(table_name)
    col_defs = ['"id" SERIAL PRIMARY KEY']
    for col in columns:
        col_defs.append(f'{_quote_ident(col["key"])} {col["sql_type"]}')
    col_defs.append('"_created_at" TIMESTAMP DEFAULT CURRENT_TIMESTAMP')
    col_defs.append('"_updated_at" TIMESTAMP DEFAULT CURRENT_TIMESTAMP')
    col_defs.append('"_fingerprint" VARCHAR(64)')
    col_defs.append('"_compare_key" VARCHAR(512)')
    col_defs.append('"_identity_key" VARCHAR(64)')
    col_defs.append(f'"_status" VARCHAR(64) DEFAULT \'{STATUS_OPEN}\'')
    col_defs.append('"_closed_at" VARCHAR(32)')
    ddl = f'CREATE TABLE {_quote_ident(ptable)} ({", ".join(col_defs)})'
    conn.execute(text(ddl))

    # ── 业务索引：加速对账查询和状态筛选 ──
    # 指纹索引 — 扫描对账核心（同一漏洞判定 JOIN/WHERE）
    conn.execute(text(
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_fingerprint ON {_quote_ident(ptable)} ("_fingerprint")'
    ))
    # 身份指纹索引 — 平台适配器身份去重
    conn.execute(text(
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_identity_key ON {_quote_ident(ptable)} ("_identity_key")'
    ))
    # 状态索引 — scope 筛选（仍关注/历史留存），partial index 只索引活跃行
    conn.execute(text(
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_status_active ON {_quote_ident(ptable)} ("_status") '
        f'WHERE "_status" IS NULL OR "_status" NOT IN (\'Closed\', \'例外的\', \'已忽略\')'
    ))
    # 比对键索引 — 数据指纹比对的 fallback
    conn.execute(text(
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_compare_key ON {_quote_ident(ptable)} ("_compare_key")'
    ))
    # 创建时间索引 — 排序和分页
    conn.execute(text(
        f'CREATE INDEX IF NOT EXISTS idx_{ptable}_created_at ON {_quote_ident(ptable)} ("_created_at" DESC)'
    ))


def _bulk_insert(
    conn,
    table_name: str,
    columns: list[dict],
    rows: list[dict],
    *,
    default_status: str | None = None,
) -> int:
    """批量插入行数据，每 500 行一批次执行多行 INSERT。

    优化前：逐行 execute（N 次网络往返）
    优化后：多行 VALUES（ceil(N/500) 次往返）
    """
    if not rows:
        return 0
    ptable = physical_table(table_name)
    keys = [c["key"] for c in columns]
    meta_keys = []
    if default_status:
        meta_keys = ["_status"]
    all_keys = keys + meta_keys
    quoted = ", ".join(_quote_ident(k) for k in all_keys)

    BATCH = 500
    inserted = 0
    for i in range(0, len(rows), BATCH):
        chunk = rows[i:i + BATCH]
        # 构建多行 VALUES 子句
        values_parts = []
        params: dict[str, Any] = {}
        for j, row in enumerate(chunk):
            placeholders = []
            for k in keys:
                pname = f"{k}_{j}"
                placeholders.append(f":{pname}")
                params[pname] = str(row.get(k, "") or "")
            for mk in meta_keys:
                pname = f"{mk}_{j}"
                placeholders.append(f":{pname}")
                params[pname] = default_status
            values_parts.append(f"({', '.join(placeholders)})")
        values_sql = ", ".join(values_parts)
        conn.execute(
            text(f'INSERT INTO {_quote_ident(ptable)} ({quoted}) VALUES {values_sql}'),
            params,
        )
        inserted += len(chunk)
    return inserted


def _parse_fallback(content: bytes) -> tuple[list[dict], list[dict]]:
    """通用解析：先尝试 Excel，再尝试 CSV。"""
    from app.services.generic_parser import parse_excel_generic

    try:
        return parse_excel_generic(content)
    except Exception:
        pass
    # 尝试 CSV（多编码兼容）
    import csv, io as _io
    text = None
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "cp1252", "latin-1"):
        try:
            text = content.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        raise ValueError("无法识别文件编码，请另存为 UTF-8 格式")
    reader = csv.DictReader(_io.StringIO(text))
    rows = list(reader)
    if not rows:
        raise ValueError("CSV 文件为空")
    columns = []
    seen = set()
    for i, h in enumerate(reader.fieldnames or []):
        key = f"c{i:03d}_{h.strip().lower().replace(' ','_')[:48]}"
        while key in seen:
            key = f"{key}_{i}"
        seen.add(key)
        columns.append({"key": key, "label": h.strip(), "sql_type": "TEXT"})
    return columns, rows


def _extract_columns_from_records(records: list[dict], content: bytes, filename: str) -> tuple[list[dict], list[dict]]:
    """从平台解析的记录中提取列定义，兼容列名到内部字段的映射。"""
    from app.column_types import infer_sql_type_for_label

    if not records:
        raise ValueError("文件中没有数据行")

    # 收集所有出现的键
    all_keys = list(records[0].keys())
    columns = []
    seen = set()
    for i, key in enumerate(all_keys):
        # 计算最大长度用于类型推断
        max_len = max((len(str(r.get(key, ""))) for r in records), default=0)
        sql_type = infer_sql_type_for_label(key, max_len)
        safe_key = key.lower().replace(" ", "_").replace("-", "_")[:48]
        while safe_key in seen:
            safe_key = f"{safe_key}_{i}"
        seen.add(safe_key)
        columns.append({"key": safe_key, "label": key, "sql_type": sql_type})

    # 将 record 的键映射到安全键
    key_map = {all_keys[i]: columns[i]["key"] for i in range(len(all_keys))}
    rows = [{key_map[k]: str(v) if v is not None else "" for k, v in r.items()} for r in records]

    return columns, rows


def init_system_from_file(
    db: Session,
    *,
    display_name: str,
    table_name: str,
    content: bytes,
    filename: str,
    user: User | None,
    platform_slug: str | None = None,
) -> ManagedSystem:
    display_name = display_name.strip()
    if not display_name:
        raise ValueError("请填写系统显示名称")
    table_name = validate_table_name(table_name)

    if db.query(ManagedSystem).filter(ManagedSystem.table_name == table_name).first():
        raise ValueError(f"表名 sys_{table_name} 已存在")
    if db.query(ManagedSystem).filter(ManagedSystem.display_name == display_name).first():
        raise ValueError(f"系统名称「{display_name}」已存在")

    # 列和行提取：优先使用平台适配器，否则用通用 Excel 解析
    if platform_slug:
        from app.platforms import registry
        platform = registry.get(platform_slug)
        if platform:
            records = platform.parse_excel(content)
            # 从平台解析的记录中提取列定义
            columns, rows = _extract_columns_from_records(records, content, file.filename if 'file' in dir() else filename)
        else:
            columns, rows = _parse_fallback(content)
    else:
        columns, rows = _parse_fallback(content)
    slug = table_name

    ptable = physical_table(table_name)
    try:
        _create_physical_table(db, table_name, columns)
        db.commit()  # DDL 立即提交
        inserted = _bulk_insert(db, table_name, columns, rows, default_status=STATUS_OPEN)
        db.commit()
    except Exception:
        db.rollback()
        try:
            db.execute(text(f"DROP TABLE IF EXISTS {_quote_ident(ptable)}"))
            db.commit()
        except Exception:
            db.rollback()
        raise

    system = ManagedSystem(
        slug=slug,
        display_name=display_name,
        table_name=table_name,
        physical_table=ptable,
        columns_json=json.dumps(columns, ensure_ascii=False),
        row_count=inserted,
        init_filename=filename,
        platform_slug=platform_slug,
        created_by_id=user.id if user else None,
    )
    db.add(system)
    db.commit()
    db.refresh(system)
    from app.services.system_meta import backfill_fingerprints

    # 将平台适配器传入，使用平台绑定的指纹算法回填
    _platform = None
    if platform_slug:
        from app.platforms import registry
        _platform = registry.get(platform_slug)
    backfill_fingerprints(db, system, platform=_platform)
    log_action(
        db,
        user,
        "system_init",
        "managed_system",
        str(system.id),
        {"display_name": display_name, "table": ptable, "rows": inserted, "platform": platform_slug},
    )
    return system


def _filterable_keys(columns: list[dict]) -> set[str]:
    return {c["key"] for c in columns} | META_FILTER_KEYS


def _build_records_where(
    columns: list[dict],
    *,
    filters: dict[str, str] | None,
    scope: str,
) -> tuple[str, dict[str, Any]]:
    """返回 (WHERE 子句含前导空格或空, 查询参数)。"""
    where_parts: list[str] = []
    params: dict[str, Any] = {}
    allowed = _filterable_keys(columns)

    if scope == SCOPE_ACTIVE:
        excluded = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
        where_parts.append(f'COALESCE("_status", \'新增的\') NOT IN ({excluded})')
    elif scope == SCOPE_HISTORY:
        included = ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
        where_parts.append(f'COALESCE("_status", \'新增的\') IN ({included})')

    for i, (key, val) in enumerate((filters or {}).items()):
        if key not in allowed or not str(val).strip():
            continue
        pname = f"f{i}"
        where_parts.append(
            f'{_quote_ident(key)} ILIKE :{pname}'
        )
        params[pname] = f"%{str(val).strip()}%"

    where_sql = f" WHERE {' AND '.join(where_parts)}" if where_parts else ""
    return where_sql, params


def fetch_records(
    db: Session,
    system: ManagedSystem,
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
    skip: int = 0,
    limit: int | None = 50,
) -> tuple[list[dict], int]:
    """查询记录；limit=None 时不分页（用于导出，需自行限制上限）。"""
    ensure_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    ptable = system.physical_table
    where_sql, where_params = _build_records_where(columns, filters=filters, scope=scope)

    count_sql = text(f'SELECT COUNT(*) FROM {_quote_ident(ptable)}{where_sql}')
    total = int(db.execute(count_sql, where_params).scalar() or 0)

    params = dict(where_params)
    order = '"id" DESC'
    if limit is None:
        list_sql = text(f'SELECT * FROM {_quote_ident(ptable)}{where_sql} ORDER BY {order}')
    else:
        params["skip"] = skip
        params["limit"] = limit
        list_sql = text(
            f'SELECT * FROM {_quote_ident(ptable)}{where_sql} ORDER BY {order} OFFSET :skip LIMIT :limit'
        )
    rows = db.execute(list_sql, params).mappings().all()
    items = [_row_to_dict(r, columns) for r in rows]
    return items, total


def list_records(
    db: Session,
    system: ManagedSystem,
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
    skip: int = 0,
    limit: int = 50,
) -> tuple[list[dict], int]:
    return fetch_records(db, system, filters=filters, scope=scope, skip=skip, limit=limit)


def _row_to_dict(row, columns: list[dict]) -> dict:
    data = {c["key"]: row.get(c["key"]) for c in columns}
    for meta in META_COLUMN_DEFS:
        val = row.get(meta["key"])
        if val is not None and not isinstance(val, str):
            val = str(val)
        data[meta["key"]] = val
    for k, v in data.items():
        if v is not None and not isinstance(v, str) and not k.startswith("_"):
            data[k] = str(v)
    return {
        "id": row["id"],
        "data": data,
        "created_at": row.get("_created_at"),
        "updated_at": row.get("_updated_at"),
    }


def get_record(db: Session, system: ManagedSystem, record_id: int) -> dict | None:
    columns = json.loads(system.columns_json)
    ptable = system.physical_table
    sql = text(f'SELECT * FROM {_quote_ident(ptable)} WHERE "id" = :id')
    row = db.execute(sql, {"id": record_id}).mappings().first()
    if not row:
        return None
    return _row_to_dict(row, columns)


def create_record(db: Session, system: ManagedSystem, data: dict[str, str], user: User | None) -> dict:
    ensure_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    col_keys = {c["key"] for c in columns}
    payload = {k: (data.get(k) or "").strip() for k in col_keys}
    meta_payload: dict[str, str] = {}
    if "_status" in data and str(data.get("_status", "")).strip():
        meta_payload["_status"] = str(data["_status"]).strip()
    else:
        meta_payload["_status"] = STATUS_OPEN
    insert_keys = list(col_keys) + list(meta_payload.keys())
    ptable = system.physical_table
    quoted = ", ".join(_quote_ident(k) for k in insert_keys)
    placeholders = ", ".join(f":{k}" for k in insert_keys)
    payload.update(meta_payload)
    sql = text(f'INSERT INTO {_quote_ident(ptable)} ({quoted}) VALUES ({placeholders}) RETURNING "id"')
    rid = db.execute(sql, payload).scalar()
    db.commit()
    recompute_row_fingerprint(db, system, int(rid), payload)
    db.commit()
    system.row_count = (system.row_count or 0) + 1
    db.commit()
    log_action(db, user, "create", "system_record", f"{system.slug}:{rid}", {"system": system.slug})
    rec = get_record(db, system, int(rid))
    assert rec is not None
    return rec


def update_record(
    db: Session,
    system: ManagedSystem,
    record_id: int,
    data: dict[str, str],
    user: User | None,
) -> dict | None:
    columns = json.loads(system.columns_json)
    col_keys = {c["key"] for c in columns}
    sets = []
    params: dict[str, Any] = {"id": record_id}
    for key in col_keys:
        if key in data:
            sets.append(f'{_quote_ident(key)} = :{key}')
            params[key] = (data[key] or "").strip()
    for key in META_EDITABLE_KEYS:
        if key in data:
            sets.append(f'{_quote_ident(key)} = :{key}')
            params[key] = (data[key] or "").strip()
    if not sets:
        return get_record(db, system, record_id)
    sets.append('"_updated_at" = :now')
    params["now"] = datetime.utcnow()
    ptable = system.physical_table
    sql = text(f'UPDATE {_quote_ident(ptable)} SET {", ".join(sets)} WHERE "id" = :id')
    result = db.execute(sql, params)
    db.commit()
    if result.rowcount == 0:
        return None
    rec = get_record(db, system, record_id)
    if rec:
        row_payload = {c["key"]: (rec["data"].get(c["key"]) or "") for c in columns}
        recompute_row_fingerprint(db, system, record_id, row_payload)
        db.commit()
    log_action(db, user, "update", "system_record", f"{system.slug}:{record_id}", {"system": system.slug})
    return get_record(db, system, record_id)


def delete_record(db: Session, system: ManagedSystem, record_id: int, user: User | None) -> bool:
    ptable = system.physical_table
    sql = text(f'DELETE FROM {_quote_ident(ptable)} WHERE "id" = :id')
    result = db.execute(sql, {"id": record_id})
    db.commit()
    if result.rowcount == 0:
        return False
    system.row_count = max(0, (system.row_count or 1) - 1)
    db.commit()
    log_action(db, user, "delete", "system_record", f"{system.slug}:{record_id}", {"system": system.slug})
    return True


def delete_system(db: Session, system: ManagedSystem, user: User | None) -> None:
    from app.services.export_template_service import delete_templates_for_system

    ptable = system.physical_table
    slug = system.slug
    db.execute(text(f'DROP TABLE IF EXISTS {_quote_ident(ptable)} CASCADE'))
    delete_templates_for_system(db, slug)
    system_id = system.id
    db.delete(system)
    db.commit()
    log_action(db, user, "delete", "managed_system", str(system_id), {"table": ptable, "dropped": True})


def get_filter_options(
    db: Session,
    system: ManagedSystem,
    column_key: str,
    *,
    filters: dict[str, str] | None = None,
    scope: str = SCOPE_ALL,
    limit: int = 80,
) -> list[str]:
    """筛选项下拉：仅返回当前 scope 与已选条件下库内实际存在的去重值。"""
    ensure_meta_columns(db, system)
    columns = json.loads(system.columns_json)
    allowed = _filterable_keys(columns)
    if column_key not in allowed:
        return []
    ptable = system.physical_table
    other_filters = {
        k: v for k, v in (filters or {}).items() if k != column_key and k in allowed and str(v).strip()
    }
    where_sql, params = _build_records_where(columns, filters=other_filters, scope=scope)
    params["limit"] = limit

    if column_key == "_status":
        col_q = f'COALESCE({_quote_ident("_status")}, :status_default)'
        params["status_default"] = STATUS_OPEN
        non_empty = f"TRIM({col_q}) != ''"
    else:
        col_q = _quote_ident(column_key)
        non_empty = f"{col_q} IS NOT NULL AND TRIM({col_q}) != ''"

    if where_sql:
        full_where = f"{where_sql} AND {non_empty}"
    else:
        full_where = f" WHERE {non_empty}"

    distinct_sql = (
        f"SELECT DISTINCT {col_q} AS v FROM {_quote_ident(ptable)}{full_where} ORDER BY v LIMIT :limit"
    )
    rows = db.execute(text(distinct_sql), params).scalars().all()
    return [str(v) for v in rows if v is not None and str(v).strip()]


def widen_column_to_text(db: Session, system: ManagedSystem, col_key: str) -> bool:
    """将 VARCHAR 列扩为 TEXT（PostgreSQL）。已变更返回 True。"""
    columns = json.loads(system.columns_json)
    col = next((c for c in columns if c["key"] == col_key), None)
    if not col or col.get("sql_type") == "TEXT":
        return False
    ptable = system.physical_table
    db.execute(
        text(
            f'ALTER TABLE {_quote_ident(ptable)} '
            f'ALTER COLUMN {_quote_ident(col_key)} TYPE TEXT'
        )
    )
    col["sql_type"] = "TEXT"
    system.columns_json = json.dumps(columns, ensure_ascii=False)
    return True


def ensure_columns_fit_row_data(
    db: Session,
    system: ManagedSystem,
    rows_data: list[dict[str, str]],
) -> None:
    """扫描/导入前：按实际数据长度将不足的 VARCHAR 列扩为 TEXT。"""
    if not rows_data:
        return
    columns = json.loads(system.columns_json)
    max_lens: dict[str, int] = {c["key"]: 0 for c in columns}
    for row in rows_data:
        for key in max_lens:
            max_lens[key] = max(max_lens[key], len(str(row.get(key) or "")))

    changed = False
    for col in columns:
        if col.get("sql_type") == "TEXT":
            continue
        key = col["key"]
        label = col.get("label", "")
        need_text = label.strip() in LONG_TEXT_LABELS or max_lens.get(key, 0) > 512
        if need_text and widen_column_to_text(db, system, key):
            changed = True
    if changed:
        db.commit()
        db.refresh(system)


def add_custom_column(
    db: Session,
    system: ManagedSystem,
    *,
    label: str,
    sql_type: str = "TEXT",
    user: User | None = None,
) -> dict:
    label = label.strip()
    if not label:
        raise ValueError("列名不能为空")
    if len(label) > 128:
        raise ValueError("列名过长")

    columns = json.loads(system.columns_json)
    labels = {c["label"].strip() for c in columns}
    if label in labels:
        raise ValueError(f"列「{label}」已存在")
    for m in META_COLUMN_DEFS:
        if m["label"] == label:
            raise ValueError(f"列名与系统保留列冲突")

    existing_keys = {c["key"] for c in columns}
    key = infer_column_key_for_label(label, existing_keys)
    sql_type = sql_type.upper()
    if sql_type not in ("TEXT", "VARCHAR(512)", "VARCHAR(256)", "VARCHAR(128)"):
        sql_type = "TEXT"

    ptable = system.physical_table
    db.execute(text(f'ALTER TABLE {_quote_ident(ptable)} ADD COLUMN IF NOT EXISTS {_quote_ident(key)} {sql_type}'))
    col_def = {"key": key, "label": label, "sql_type": sql_type, "user_added": True}
    columns.append(col_def)
    system.columns_json = json.dumps(columns, ensure_ascii=False)
    db.commit()
    db.refresh(system)
    log_action(db, user, "add_column", "managed_system", str(system.id), {"label": label, "key": key})
    return col_def


def set_filter_order(
    db: Session,
    system: ManagedSystem,
    *,
    mode: str,
    order: list[str],
    user: User | None = None,
) -> dict[str, list[str]]:
    if mode not in FILTER_ORDER_MODES:
        raise ValueError("mode 须为 system 或 scanner")
    all_cols = json.loads(system.columns_json) + [{"key": m["key"]} for m in META_COLUMN_DEFS]
    allowed = {c["key"] for c in all_cols}
    seen: set[str] = set()
    cleaned: list[str] = []
    for key in order:
        k = str(key).strip()
        if not k or k not in allowed or k in seen:
            continue
        seen.add(k)
        cleaned.append(k)
    current = _load_filter_order(system)
    current[mode] = cleaned
    system.filter_order_json = json.dumps(current, ensure_ascii=False)
    db.commit()
    db.refresh(system)
    log_action(db, user, "update", "filter_order", str(system.id), {"mode": mode, "count": len(cleaned)})
    return current
