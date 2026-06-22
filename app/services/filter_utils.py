from sqlalchemy.orm import Query, Session
from sqlalchemy import text

from app.config import ARCHIVE_STATUSES, FILTER_OPTION_LIMIT, SCOPE_HISTORY
from app.models import CustomFieldDefinition, CustomFieldValue, Vulnerability

FILTER_FIELDS = (
    "source_vuln_id",
    "cve_base",
    "cve_number",
    "vuln_name",
    "container_name",
    "software",
    "image_name",
    "status",
    "assignee",
    "priority",
    "asset_ip",
    "cluster_name",
    "namespace",
    "remark",
)

CUSTOM_PREFIX = "cf_"


def split_filters(filters: dict[str, str] | None) -> tuple[dict[str, str], dict[str, str]]:
    base: dict[str, str] = {}
    custom: dict[str, str] = {}
    for k, v in (filters or {}).items():
        if k.startswith(CUSTOM_PREFIX):
            custom[k[len(CUSTOM_PREFIX) :]] = v
        else:
            base[k] = v
    return base, custom


def apply_scope(q: Query, scope: str) -> Query:
    if scope == "active":
        return q.filter(Vulnerability.status.notin_(ARCHIVE_STATUSES))
    if scope == SCOPE_HISTORY:
        return q.filter(Vulnerability.status.in_(ARCHIVE_STATUSES))
    return q


def apply_filters(q: Query, filters: dict[str, str], *, exclude: str | None = None) -> Query:
    """所有筛选项均支持模糊匹配（类似 Excel 筛选框输入）。"""
    for field, value in filters.items():
        if field == exclude or field not in FILTER_FIELDS:
            continue
        val = (value or "").strip()
        if not val:
            continue
        col = getattr(Vulnerability, field)
        q = q.filter(col.ilike(f"%{val}%"))
    return q


def apply_custom_filters(q: Query, db: Session, custom_filters: dict[str, str]) -> Query:
    for field_key, value in custom_filters.items():
        val = (value or "").strip()
        if not val:
            continue
        defn = (
            db.query(CustomFieldDefinition)
            .filter(CustomFieldDefinition.field_key == field_key, CustomFieldDefinition.is_active.is_(True))
            .first()
        )
        if not defn:
            continue
        subq = db.query(CustomFieldValue.vulnerability_id).filter(
            CustomFieldValue.field_id == defn.id,
            CustomFieldValue.value.ilike(f"%{val}%"),
        )
        q = q.filter(Vulnerability.id.in_(subq))
    return q


def list_vulnerabilities(
    db: Session,
    filters: dict[str, str] | None,
    scope: str,
    skip: int,
    limit: int,
) -> tuple[list[Vulnerability], int]:
    base_filters, custom_filters = split_filters(filters)
    q = apply_scope(db.query(Vulnerability), scope)
    q = apply_filters(q, base_filters)
    q = apply_custom_filters(q, db, custom_filters)
    total = q.count()
    items = q.order_by(Vulnerability.updated_at.desc()).offset(skip).limit(limit).all()
    return items, total


def get_filter_options(
    db: Session,
    filters: dict[str, str] | None,
    scope: str,
) -> dict[str, list[str]]:
    from app.services import custom_field_service

    base_filters, custom_filters = split_filters(filters)
    options: dict[str, list[str]] = {}

    # ── 优化：无筛选条件时，单次查询收集所有字段的 DISTINCT 值 ──
    if not base_filters and not custom_filters:
        _fast_filter_options(db, scope, options)
    else:
        # 有筛选条件时，逐字段查询（需要排除当前字段的筛选值）
        for field in FILTER_FIELDS:
            q = apply_scope(db.query(Vulnerability), scope)
            q = apply_filters(q, base_filters, exclude=field)
            q = apply_custom_filters(q, db, {k: v for k, v in custom_filters.items() if k != field})
            col = getattr(Vulnerability, field)
            rows = (
                q.with_entities(col)
                .filter(col.isnot(None), col != "")
                .distinct()
                .order_by(col)
                .limit(FILTER_OPTION_LIMIT)
                .all()
            )
            options[field] = sorted({str(r[0]).strip() for r in rows if r[0] is not None})

    # 自定义字段筛选项（键名带 cf_ 前缀）
    for defn in custom_field_service.list_definitions(db):
        if not defn.show_in_filter:
            continue
        q = apply_scope(db.query(Vulnerability.id), scope)
        q = apply_filters(q, base_filters)
        q = apply_custom_filters(q, db, {k: v for k, v in custom_filters.items() if k != defn.field_key})
        vuln_ids = [r[0] for r in q.all()]
        options[f"{CUSTOM_PREFIX}{defn.field_key}"] = custom_field_service.get_filter_options(
            db, defn.field_key, vuln_ids or None
        )

    return options


def _fast_filter_options(db: Session, scope: str, options: dict[str, list[str]]) -> None:
    """无筛选条件时的快速路径：单次表扫描收集所有筛选项。

    使用 PostgreSQL 的 LATERAL 子查询为每个字段取 DISTINCT 值，
    避免 14 次独立查询的网络往返和重复 seq scan。
    """
    from app.config import ARCHIVE_STATUSES

    # 构建 scope 过滤条件
    if scope == "active":
        excluded = ", ".join(f"'{s}'" for s in ARCHIVE_STATUSES)
        scope_where = f"v.status NOT IN ({excluded})"
    elif scope == "history":
        included = ", ".join(f"'{s}'" for s in ARCHIVE_STATUSES)
        scope_where = f"v.status IN ({included})"
    else:
        scope_where = "TRUE"

    # 单次查询收集所有字段的 top-N 去重值
    # 使用 UNION ALL 合并各字段的 DISTINCT 查询
    union_parts = []
    for field in FILTER_FIELDS:
        col_name = field
        union_parts.append(f"""
            SELECT '{field}' AS field_name, v.{col_name}::TEXT AS val
            FROM vulnerabilities v
            WHERE {scope_where}
              AND v.{col_name} IS NOT NULL
              AND v.{col_name}::TEXT != ''
            GROUP BY v.{col_name}
            LIMIT {FILTER_OPTION_LIMIT}
        """)

    union_sql = " UNION ALL ".join(union_parts)

    try:
        rows = db.execute(text(union_sql)).all()
    except Exception:
        # 降级：逐字段查询
        for field in FILTER_FIELDS:
            q = apply_scope(db.query(Vulnerability), scope)
            col = getattr(Vulnerability, field)
            rows = (
                q.with_entities(col)
                .filter(col.isnot(None), col != "")
                .distinct()
                .order_by(col)
                .limit(FILTER_OPTION_LIMIT)
                .all()
            )
            options[field] = sorted({str(r[0]).strip() for r in rows if r[0] is not None})
        return

    # 按字段名分组
    from collections import defaultdict
    grouped: dict[str, set[str]] = defaultdict(set)
    for field_name, val in rows:
        if val:
            grouped[field_name].add(str(val).strip())

    for field in FILTER_FIELDS:
        options[field] = sorted(grouped.get(field, set()))
