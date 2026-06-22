from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.business_key import compute_fingerprint_from_record
from app.config import RECONCILE_EXCLUDE_STATUSES, STATUS_NEW
from app.models import ImportBatch, User, Vulnerability
from app.parser import make_business_key
from app.schemas import VulnCreate, VulnUpdate
from app.services.audit_service import log_action


def _resolve_match_key(data: dict) -> str:
    if data.get("fingerprint"):
        return data["fingerprint"]
    if data.get("match_key"):
        return data["match_key"]
    return compute_fingerprint_from_record(data)


def _apply_scan_fields(vuln: Vulnerability, data: dict, *, skip_fields: frozenset[str] | None = None) -> None:
    skip = skip_fields or frozenset()
    for field in (
        "source_vuln_id",
        "vuln_name",
        "cve_number",
        "cve_base",
        "vuln_address",
        "fix_urgency",
        "container_name",
        "container_id",
        "workload_id",
        "image_name",
        "software",
        "jar_path",
        "asset_id",
        "asset_ip",
        "asset_ip_public",
        "asset_remark",
        "group_name",
        "group_id",
        "cluster_name",
        "cluster_id",
        "namespace",
        "vuln_description",
        "scan_type",
        "fix_suggestion",
        "scanner_status",
        "first_seen_at",
        "last_seen_at",
    ):
        if field in skip:
            continue
        if field in data and data[field] is not None and str(data[field]).strip() != "":
            setattr(vuln, field, data[field])
    mk = data.get("match_key") or _resolve_match_key(data)
    vuln.identity_key = mk


def create_import_batch(db: Session, filename: str, user: User | None) -> ImportBatch:
    batch = ImportBatch(filename=filename, created_by_id=user.id if user else None)
    db.add(batch)
    db.commit()
    db.refresh(batch)
    return batch


def get_import_batch(db: Session, batch_id: str) -> ImportBatch | None:
    return db.query(ImportBatch).filter(ImportBatch.id == batch_id).first()


def list_vulnerabilities(db: Session, filters, scope: str, skip: int, limit: int):
    """列表查询：先取分页数据，再批量预加载自定义字段值（避免 N+1）。"""
    from app.services.filter_utils import list_vulnerabilities as _list
    from app.services.custom_field_service import get_values_map

    items, total = _list(db, filters, scope, skip, limit)

    # 批量预加载所有自定义字段值
    vuln_ids = [i.id for i in items]
    cf_map = get_values_map(db, vuln_ids) if vuln_ids else {}

    return items, total, cf_map


def get_filter_options(db: Session, filters, scope: str):
    from app.services.filter_utils import get_filter_options as _opts

    return _opts(db, filters, scope)


def get_vulnerability(db: Session, vuln_id: int) -> Vulnerability | None:
    return db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()


def vuln_to_out(db: Session, vuln: Vulnerability, custom_fields: dict | None = None) -> dict:
    if custom_fields is None:
        from app.services.custom_field_service import get_values_for_vuln
        cf = get_values_for_vuln(db, vuln.id)
    else:
        cf = custom_fields or {}

    return {
        "id": vuln.id,
        "business_key": vuln.business_key,
        "source_vuln_id": vuln.source_vuln_id,
        "vuln_name": vuln.vuln_name,
        "cve_number": vuln.cve_number,
        "cve_base": vuln.cve_base,
        "container_name": vuln.container_name,
        "container_id": vuln.container_id,
        "workload_id": vuln.workload_id,
        "image_name": vuln.image_name,
        "software": vuln.software,
        "jar_path": vuln.jar_path,
        "asset_id": vuln.asset_id,
        "asset_ip": vuln.asset_ip,
        "cluster_name": vuln.cluster_name,
        "cluster_id": vuln.cluster_id,
        "namespace": vuln.namespace,
        "status": vuln.status,
        "remark": vuln.remark,
        "assignee": vuln.assignee,
        "priority": vuln.priority,
        "first_seen_at": vuln.first_seen_at,
        "last_seen_at": vuln.last_seen_at,
        "closed_at": vuln.closed_at,
        "created_at": vuln.created_at,
        "updated_at": vuln.updated_at,
        "custom_fields": cf,
    }


def create_vulnerability(db: Session, data: VulnCreate, user: User | None) -> Vulnerability:
    key = make_business_key(data.source_vuln_id)
    existing = db.query(Vulnerability).filter(Vulnerability.business_key == key).first()
    if existing:
        raise ValueError("该漏洞ID已存在")

    payload = data.model_dump(exclude_unset=True)
    vuln = Vulnerability(business_key=key, status=data.status or STATUS_NEW, **payload)
    vuln.identity_key = _resolve_match_key(payload)
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    log_action(db, user, "create", "vulnerability", str(vuln.id), {"business_key": key})
    return vuln


def update_vulnerability(db: Session, vuln_id: int, data: VulnUpdate, user: User | None) -> Vulnerability | None:
    from app.services.status_service import is_historical_status

    vuln = get_vulnerability(db, vuln_id)
    if not vuln:
        return None
    if is_historical_status(vuln.status):
        raise ValueError("历史记录不可编辑")

    if data.status is not None:
        vuln.status = data.status
    if data.remark is not None:
        vuln.remark = data.remark
    if data.assignee is not None:
        vuln.assignee = data.assignee
    if data.priority is not None:
        vuln.priority = data.priority

    if data.custom_fields:
        from app.services.custom_field_service import set_values_for_vuln

        set_values_for_vuln(db, vuln_id, data.custom_fields)

    db.commit()
    db.refresh(vuln)
    log_action(db, user, "update", "vulnerability", str(vuln.id), {})
    return vuln


def delete_vulnerability(db: Session, vuln_id: int, user: User | None) -> bool:
    from app.services.status_service import is_historical_status

    vuln = get_vulnerability(db, vuln_id)
    if not vuln:
        return False
    if is_historical_status(vuln.status):
        raise ValueError("历史记录不可删除")
    db.delete(vuln)
    db.commit()
    log_action(db, user, "delete", "vulnerability", str(vuln_id), {})
    return True


def get_stats(db: Session) -> dict:
    """单次聚合查询获取全部统计指标，避免 5 次独立 COUNT 扫表。

    使用 PostgreSQL FILTER 子句在一次 seq scan 中完成所有条件计数，
    仅 GROUP BY status 需要额外一次扫描（也可合并但会使查询复杂）。
    """
    excluded = tuple(RECONCILE_EXCLUDE_STATUSES)
    row = db.execute(
        text("""
            SELECT
                COUNT(*) AS total,
                COUNT(*) FILTER (WHERE status NOT IN :excluded) AS active,
                COUNT(*) FILTER (WHERE status = :new) AS new_count,
                COUNT(*) FILTER (WHERE status IN :excluded) AS history
            FROM vulnerabilities
        """),
        {"excluded": excluded, "new": STATUS_NEW},
    ).mappings().first()

    total = row["total"] or 0
    active = row["active"] or 0
    new_count = row["new_count"] or 0
    history = row["history"] or 0
    open_count = max(0, active - new_count)

    by_status = dict(
        db.query(Vulnerability.status, func.count(Vulnerability.id))
        .group_by(Vulnerability.status)
        .all()
    )
    return {
        "total": total,
        "active_total": active,
        "new_count": new_count,
        "open_count": open_count,
        "history_total": history,
        "by_status": {str(k): v for k, v in by_status.items()},
    }
