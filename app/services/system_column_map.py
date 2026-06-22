# -*- coding: utf-8 -*-
"""扫描 Excel 字段与系统动态表列的映射。"""
from __future__ import annotations

from app.business_key import compute_match_key_from_record, compute_match_key_from_row

SCANNER_FIELD_LABELS: dict[str, list[str]] = {
    "source_vuln_id": ["漏洞ID"],
    "vuln_name": ["漏洞名称"],
    "cve_number": ["CVE编号"],
    "vuln_address": ["漏洞地址"],
    "fix_urgency": ["修复紧急度"],
    "container_name": ["容器名称"],
    "container_id": ["容器ID"],
    "workload_id": ["工作负载ID"],
    "image_name": ["镜像名称"],
    "asset_id": ["影响资产ID", "影响资产ID "],
    "asset_ip_public": ["影响资产IP（公网）"],
    "asset_ip": ["影响资产IP（私网）"],
    "asset_remark": ["影响资产备注名称"],
    "group_name": ["分组"],
    "group_id": ["分组ID"],
    "cluster_name": ["集群名称"],
    "cluster_id": ["集群ID"],
    "namespace": ["命名空间"],
    "vuln_description": ["漏洞说明"],
    "scan_type": ["扫描类型"],
    "fix_suggestion": ["修复建议"],
    "scanner_status": ["漏洞状态", "客户端状态"],
    "first_seen_at": ["首次发现时间"],
    "last_seen_at": ["最近一次发现时间"],
}


def build_scanner_column_map(columns: list[dict]) -> dict[str, str]:
    label_to_key = {c["label"].strip(): c["key"] for c in columns}
    for c in columns:
        label_to_key[c["label"]] = c["key"]
    mapping: dict[str, str] = {}
    for field, labels in SCANNER_FIELD_LABELS.items():
        for label in labels:
            if label in label_to_key:
                mapping[field] = label_to_key[label]
                break
    return mapping


def is_scanner_system(columns: list[dict]) -> bool:
    labels = {c["label"].strip() for c in columns}
    return "漏洞ID" in labels and ("CVE编号" in labels or "漏洞说明" in labels)


def compute_row_match_key(row: dict[str, str], columns: list[dict]) -> str:
    return compute_match_key_from_row(row, columns)


def compute_record_match_key(record: dict) -> str:
    return compute_match_key_from_record(record)


def scanner_record_to_row(record: dict, col_map: dict[str, str]) -> dict[str, str]:
    row: dict[str, str] = {}
    for field, col_key in col_map.items():
        val = record.get(field)
        row[col_key] = "" if val is None else str(val).strip()
    return row
