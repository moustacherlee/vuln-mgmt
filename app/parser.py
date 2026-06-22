# -*- coding: utf-8 -*-
import re
import uuid
from io import BytesIO
from typing import Any

import pandas as pd

from app.business_key import (
    compute_compare_key_from_record,
    compute_fingerprint_from_record,
)


def extract_software(desc: Any) -> str | None:
    if pd.isna(desc):
        return None
    m = re.search(r"软件[:：]([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


def extract_path(desc: Any) -> str | None:
    if pd.isna(desc):
        return None
    m = re.search(r"路径[:：]([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


_CONTAINER_NAME_RE = re.compile(r"ContainerName\s*[:：]\s*([^,;\n]+)", re.IGNORECASE)


def extract_container_name_from_desc(desc: Any) -> str | None:
    """从漏洞说明解析容器名（平台精简导出无「容器名称」列时使用）。"""
    if pd.isna(desc):
        return None
    m = _CONTAINER_NAME_RE.search(str(desc))
    if not m:
        return None
    name = m.group(1).strip()
    if not name or name.lower() in ("nan", "none", "null", "-"):
        return None
    return name


def extract_cve_base(cve: Any) -> str | None:
    if pd.isna(cve):
        return None
    s = str(cve).strip()
    m = re.match(r"([A-Z]+-\d+-\d+|AVD-\d+-\d+)", s)
    return m.group(1) if m else s.split("(")[0].strip()


def make_business_key(source_vuln_id: str | None) -> str:
    """平台流水号，仅作行级唯一键；同一漏洞判定用数据指纹（资产+作用域+漏洞名）。"""
    if source_vuln_id and str(source_vuln_id).strip():
        return f"id:{str(source_vuln_id).strip()}"
    return f"manual:{uuid.uuid4().hex}"


def _cell(row: pd.Series, col: str, default: str = "") -> str:
    val = row.get(col)
    if pd.isna(val):
        return default
    if isinstance(val, pd.Timestamp):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    return str(val).strip()


def _cell_any(row: pd.Series, *cols: str, default: str = "") -> str:
    for col in cols:
        if col in row.index:
            v = _cell(row, col)
            if v:
                return v
    return default


def _workload_id(row: pd.Series, container_name: str = "") -> str:
    if container_name:
        return container_name
    for col in ("工作负载ID", "容器ID", "容器名称"):
        v = _cell(row, col)
        if v:
            return v
    return ""


def _resolve_container_name(row: pd.Series, desc: Any) -> str:
    name = _cell(row, "容器名称")
    if name:
        return name
    return extract_container_name_from_desc(desc) or ""


def parse_excel(content: bytes) -> list[dict]:
    """Parse scanner Excel row-by-row without deduplication."""
    df = pd.read_excel(BytesIO(content))
    records: list[dict] = []

    for _, row in df.iterrows():
        desc = row.get("漏洞说明")
        software = extract_software(desc)
        cve_base = extract_cve_base(row.get("CVE编号"))
        source_vuln_id = _cell(row, "漏洞ID")
        container_name = _resolve_container_name(row, desc)
        workload_id = _workload_id(row, container_name)

        record = {
            "business_key": make_business_key(source_vuln_id),
            "source_vuln_id": source_vuln_id,
            "vuln_name": _cell(row, "漏洞名称"),
            "cve_number": _cell(row, "CVE编号"),
            "cve_base": cve_base or "",
            "vuln_address": _cell(row, "漏洞地址"),
            "fix_urgency": _cell(row, "修复紧急度"),
            "container_name": container_name,
            "container_id": _cell(row, "容器ID"),
            "workload_id": workload_id,
            "image_name": _cell(row, "镜像名称"),
            "software": software or "",
            "jar_path": extract_path(desc) or "",
            "asset_id": _cell_any(row, "影响资产ID ", "影响资产ID"),
            "asset_ip_public": _cell(row, "影响资产IP（公网）"),
            "asset_ip": _cell(row, "影响资产IP（私网）"),
            "asset_remark": _cell(row, "影响资产备注名称"),
            "group_name": _cell(row, "分组"),
            "group_id": _cell(row, "分组ID"),
            "cluster_name": _cell(row, "集群名称"),
            "cluster_id": _cell(row, "集群ID"),
            "namespace": _cell(row, "命名空间"),
            "vuln_description": _cell(row, "漏洞说明") if not pd.isna(desc) else "",
            "scan_type": _cell(row, "扫描类型"),
            "fix_suggestion": _cell(row, "修复建议"),
            "scanner_status": _cell(row, "漏洞状态"),
            "first_seen_at": _cell(row, "首次发现时间"),
            "last_seen_at": _cell(row, "最近一次发现时间"),
        }
        record["fingerprint"] = compute_fingerprint_from_record(record)
        record["compare_key"] = compute_compare_key_from_record(record)
        record["match_key"] = record["fingerprint"]
        records.append(record)

    return records
