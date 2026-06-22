"""Excel 导入与库内台账比对。

同一漏洞判定：18 列业务表头全量匹配（见 app.business_key），不用 CVE+容器 指纹，也不用平台漏洞ID。
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.business_key import compute_fingerprint_from_vuln
from app.config import RECONCILE_EXCLUDE_STATUSES, STATUS_CLOSED, STATUS_NEW
from app.models import ImportBatch, ImportStaging, Vulnerability
from app.parser import make_business_key
from app.services.reconcile_service import count_ledger_platform_scope, run_reconcile_check
from app.services.vuln_service import _apply_scan_fields, _resolve_match_key

STAGING_FIELDS = (
    "business_key",
    "source_vuln_id",
    "vuln_name",
    "cve_number",
    "cve_base",
    "vuln_address",
    "fix_urgency",
    "container_name",
    "container_id",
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
)


def bulk_insert_staging(db: Session, batch_id: str, records: list[dict]) -> None:
    db.execute(delete(ImportStaging).where(ImportStaging.batch_id == batch_id))
    rows = [
        {
            "batch_id": batch_id,
            "business_key": r["business_key"],
            **{f: r.get(f) for f in STAGING_FIELDS if f != "business_key"},
        }
        for r in records
    ]
    db.bulk_insert_mappings(ImportStaging, rows)
    db.commit()


def _vuln_match_key(vuln: Vulnerability) -> str:
    if vuln.identity_key:
        return vuln.identity_key
    return compute_fingerprint_from_vuln(vuln)


def allocate_business_key(db: Session, data: dict, allocated: set[str]) -> str:
    """为每条台账行分配全局唯一 business_key；关后又出现时新建行不与历史/本批已分配键冲突。"""
    source_id = (data.get("source_vuln_id") or "").strip()
    if source_id:
        candidate = make_business_key(source_id)
        if candidate not in allocated:
            taken = (
                db.query(Vulnerability.id).filter(Vulnerability.business_key == candidate).limit(1).first()
            )
            if not taken:
                allocated.add(candidate)
                return candidate
    key = f"row:{uuid.uuid4().hex}"
    allocated.add(key)
    return key


def _sync_platform_row_ids(vuln: Vulnerability, data: dict) -> None:
    """匹配到同一记录时，仅刷新平台最新流水号（漏洞ID）。"""
    new_id = (data.get("source_vuln_id") or "").strip()
    if new_id:
        vuln.source_vuln_id = new_id


def sync_import(db: Session, records: list[dict]) -> dict[str, int]:
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    stats = {"new_added": 0, "unchanged": 0, "reopened": 0, "closed": 0}

    file_match_keys: set[str] = set()

    active_by_match: dict[str, list[Vulnerability]] = defaultdict(list)
    for v in (
        db.query(Vulnerability)
        .filter(Vulnerability.status.notin_(RECONCILE_EXCLUDE_STATUSES))
        .yield_per(500)
    ):
        active_by_match[_vuln_match_key(v)].append(v)

    historical_match_keys: set[str] = set()
    for v in (
        db.query(Vulnerability)
        .filter(Vulnerability.status.in_(RECONCILE_EXCLUDE_STATUSES))
        .yield_per(500)
    ):
        historical_match_keys.add(_vuln_match_key(v))

    matched_active_ids: set[int] = set()
    allocated_keys: set[str] = set()

    for data in records:
        mk = data.get("match_key") or _resolve_match_key(data)
        file_match_keys.add(mk)

        candidates = [
            v
            for v in active_by_match.get(mk, [])
            if v.id is not None and v.id not in matched_active_ids
        ]

        if candidates:
            vuln = sorted(candidates, key=lambda x: x.updated_at or x.created_at, reverse=True)[0]
            _apply_scan_fields(vuln, data)
            vuln.identity_key = mk
            _sync_platform_row_ids(vuln, data)
            matched_active_ids.add(vuln.id)
            stats["unchanged"] += 1
            continue

        vuln = Vulnerability(
            business_key=allocate_business_key(db, data, allocated_keys),
            status=STATUS_NEW,
            identity_key=mk,
        )
        _apply_scan_fields(vuln, data)
        db.add(vuln)
        db.flush()
        active_by_match[mk].append(vuln)
        matched_active_ids.add(vuln.id)

        if mk in historical_match_keys:
            stats["reopened"] += 1
        else:
            stats["new_added"] += 1

    for vuln in (
        db.query(Vulnerability)
        .filter(Vulnerability.status.notin_(RECONCILE_EXCLUDE_STATUSES))
        .yield_per(500)
    ):
        if vuln.id in matched_active_ids:
            continue
        mk = _vuln_match_key(vuln)
        if mk not in file_match_keys:
            vuln.status = STATUS_CLOSED
            vuln.closed_at = now
            stats["closed"] += 1

    db.commit()
    stats["still_active"] = count_ledger_platform_scope(db)
    return stats


def _store_reconcile(batch: ImportBatch, db: Session, records: list[dict]) -> None:
    result = run_reconcile_check(db, len(records), None)
    batch.still_active = result["ledger_count_b"]
    batch.reconcile_ok = result["reconcile_ok"]
    batch.reconcile_diff = result["reconcile_diff"]
    batch.reconcile_message = result["reconcile_message"]


def run_import_batch(db: Session, batch_id: str, records: list[dict], raw_count: int) -> ImportBatch:
    batch = db.query(ImportBatch).filter(ImportBatch.id == batch_id).first()
    if not batch:
        raise ValueError("导入批次不存在")

    batch.status = "running"
    db.commit()

    try:
        bulk_insert_staging(db, batch_id, records)
        stats = sync_import(db, records)
        db.execute(delete(ImportStaging).where(ImportStaging.batch_id == batch_id))
        db.commit()

        batch.status = "done"
        batch.total_in_file = len(records)
        batch.new_added = stats["new_added"]
        batch.closed = stats["closed"]
        batch.unchanged = stats["unchanged"]
        batch.reopened = stats["reopened"]
        _store_reconcile(batch, db, records)
        batch.finished_at = datetime.utcnow()
        batch.error_message = None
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
