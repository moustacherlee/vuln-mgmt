"""漏洞状态：仅 Closed / 新增的 由导入自动维护，其余均为人工填写。"""

from __future__ import annotations

from sqlalchemy.orm import Session

from sqlalchemy import text

from app.config import RECONCILE_EXCLUDE_STATUSES, STATUS_EXCEPTION, STATUS_NEW, SUGGESTED_STATUSES
from app.models import ManagedSystem, Vulnerability
from app.services.system_meta import ensure_meta_columns


def is_reconcile_excluded(status: str | None) -> bool:
    return (status or "") in RECONCILE_EXCLUDE_STATUSES


def is_historical_record(status: str | None) -> bool:
    """Closed / 例外的 等历史留存，不可被导入或编辑改动。"""
    return is_reconcile_excluded(status)


def merge_status_option_list(*groups: list[str]) -> list[str]:
    """建议项优先，再合并库内已用状态，去重保序。"""
    seen: set[str] = set()
    ordered: list[str] = []
    for s in SUGGESTED_STATUSES:
        seen.add(s)
        ordered.append(s)
    for group in groups:
        for s in group:
            if s and s not in seen:
                seen.add(s)
                ordered.append(s)
    return ordered


def list_status_options(db: Session) -> list[str]:
    """全局漏洞表：库内已用状态 + 建议项。"""
    rows = db.query(Vulnerability.status).filter(Vulnerability.status.isnot(None), Vulnerability.status != "").distinct().all()
    distinct = [s for (s,) in sorted(rows, key=lambda r: r[0] or "") if s]
    return merge_status_option_list(distinct)


def list_system_status_options(db: Session, system: ManagedSystem) -> list[str]:
    """动态系统表：COALESCE(_status) 去重 + 建议项。"""
    ensure_meta_columns(db, system)
    ptable = system.physical_table
    q = '"' + ptable.replace('"', '""') + '"'
    rows = db.execute(
        text(
            f"SELECT DISTINCT COALESCE(\"_status\", :default) AS s FROM {q} "
            f"WHERE TRIM(COALESCE(\"_status\", :default)) != '' ORDER BY s"
        ),
        {"default": STATUS_NEW},
    ).scalars().all()
    distinct = [str(s) for s in rows if s is not None and str(s).strip()]
    return merge_status_option_list(distinct)


def reconcile_exclude_sql_literals() -> str:
    return ", ".join(f"'{s}'" for s in RECONCILE_EXCLUDE_STATUSES)
