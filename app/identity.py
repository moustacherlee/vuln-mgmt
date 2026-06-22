"""漏洞业务指纹：判定新表行与库中记录是否为「同一漏洞」。

平台漏洞ID为流水号，每次扫描/重新出现会变化，不能作为同一性依据。
指纹 = CVE_base + 工作负载 + 软件 (+ 路径，若有)。
"""

from __future__ import annotations

import hashlib
import re
from typing import Any


def _norm(value: Any) -> str:
    if value is None:
        return ""
    s = str(value).strip()
    if s.lower() in ("nan", "none", "<na>"):
        return ""
    return s.lower()


def compute_identity_key(data: dict) -> str:
    """从导入行或库记录字段计算稳定指纹（原始串，便于调试）。"""
    cve = _norm(data.get("cve_base")) or _norm(data.get("cve_number"))
    workload = _norm(data.get("workload_id")) or _norm(data.get("container_id")) or _norm(
        data.get("container_name")
    )
    software = _norm(data.get("software"))
    jar_path = _norm(data.get("jar_path"))

    if not cve and not software:
        # 极端兜底：仍不可用漏洞ID 作同一性，仅用扫描侧描述哈希
        fallback = "|".join(
            filter(
                None,
                [
                    _norm(data.get("vuln_name")),
                    _norm(data.get("image_name")),
                    _norm(data.get("asset_ip")),
                ],
            )
        )
        if fallback:
            return f"fb:{hashlib.sha256(fallback.encode()).hexdigest()[:24]}"
        return f"fb:{hashlib.sha256(_norm(data.get('source_vuln_id')).encode()).hexdigest()[:24]}"

    parts = [cve, workload, software]
    if jar_path:
        parts.append(jar_path)
    return "|".join(parts)


def identity_key_hash(identity_key: str) -> str:
    """定长索引键（入库 identity_key 列）。"""
    return hashlib.sha256(identity_key.encode("utf-8")).hexdigest()


def identity_from_vuln(vuln) -> str:
    return compute_identity_key(
        {
            "cve_base": vuln.cve_base,
            "cve_number": vuln.cve_number,
            "workload_id": getattr(vuln, "workload_id", None),
            "container_id": vuln.container_id,
            "container_name": vuln.container_name,
            "software": vuln.software,
            "jar_path": vuln.jar_path,
            "vuln_name": vuln.vuln_name,
            "image_name": vuln.image_name,
            "asset_ip": vuln.asset_ip,
            "source_vuln_id": vuln.source_vuln_id,
        }
    )
