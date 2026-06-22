"""平台导出 A 与库内台账 B 的核心对账逻辑：A = B。

A：本次导入 Excel 行数
B：库中排除 Closed、例外的 后的记录数
"""

from __future__ import annotations

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import RECONCILE_EXCLUDE_STATUSES
from app.models import Vulnerability
from app.services.status_service import is_reconcile_excluded

RECONCILE_SAMPLE_LIMIT = 20


def count_ledger_platform_scope(db: Session) -> int:
    return (
        db.query(func.count(Vulnerability.id))
        .filter(Vulnerability.status.notin_(RECONCILE_EXCLUDE_STATUSES))
        .scalar()
        or 0
    )


def count_by_status(db: Session) -> dict[str, int]:
    rows = db.query(Vulnerability.status, func.count(Vulnerability.id)).group_by(Vulnerability.status).all()
    return {str(s): c for s, c in rows}


def ledger_status_breakdown(db: Session) -> dict[str, int]:
    return {s: c for s, c in count_by_status(db).items() if not is_reconcile_excluded(s)}


def run_reconcile_check(
    db: Session,
    platform_count_a: int,
    _platform_identity_keys: set[str] | None = None,
) -> dict:
    ledger_count_b = count_ledger_platform_scope(db)
    diff = platform_count_a - ledger_count_b
    ok = diff == 0

    if ok:
        message = f"对账通过：平台导出 A={platform_count_a}，库内台账 B={ledger_count_b}，A=B。"
    else:
        message = (
            f"对账未通过：平台导出 A={platform_count_a}，库内台账 B={ledger_count_b}，"
            f"差值 {diff:+d}。请检查指纹匹配或人工状态。"
        )

    return {
        "platform_count_a": platform_count_a,
        "ledger_count_b": ledger_count_b,
        "reconcile_ok": ok,
        "reconcile_diff": diff,
        "reconcile_message": message,
        "only_in_file_sample": [],
        "only_in_ledger_sample": [],
        "ledger_by_status": ledger_status_breakdown(db),
        "exclude_statuses": list(RECONCILE_EXCLUDE_STATUSES),
    }
