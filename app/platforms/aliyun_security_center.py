# -*- coding: utf-8 -*-
"""阿里云安全中心（Aliyun Security Center）平台适配器。

封装阿里云安全中心导出 Excel 的解析逻辑：
- 列名到内部字段的映射
- 漏洞身份指纹：CVE_base + 工作负载 + 软件 (+ jar路径)
- 从「漏洞说明」列正则提取软件名、路径、容器名
"""
from __future__ import annotations

import uuid
from io import BytesIO

import pandas as pd

from app.platforms.base import BasePlatform


class AliyunSecurityCenterPlatform(BasePlatform):
    """阿里云安全中心适配器。"""

    # ── 平台元数据 ────────────────────────────────────────────────

    @property
    def platform_id(self) -> str:
        return "aliyun_security_center"

    @property
    def platform_name(self) -> str:
        return "阿里云安全中心"

    # ── 列名映射 ──────────────────────────────────────────────────

    @property
    def field_labels(self) -> dict[str, list[str]]:
        return {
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

    # ── 文件检测 ──────────────────────────────────────────────────

    def detect(self, headers: list[str]) -> bool:
        """阿里云安全中心导出的特征：包含「漏洞ID」和「CVE编号」或「漏洞说明」。"""
        clean = {h.strip() for h in headers}
        return "漏洞ID" in clean and ("CVE编号" in clean or "漏洞说明" in clean)

    # ── Excel 解析 ────────────────────────────────────────────────

    def parse_excel(self, content: bytes) -> list[dict]:
        """解析阿里云安全中心导出的 Excel，返回标准化记录列表。"""
        df = pd.read_excel(BytesIO(content))
        records: list[dict] = []

        for _, row in df.iterrows():
            desc = row.get("漏洞说明")
            software = self.extract_software(desc)
            cve_base = self.extract_cve_base(row.get("CVE编号"))
            source_vuln_id = self._cell(row, "漏洞ID")
            container_name = self._resolve_container_name(row, desc)
            workload_id = self._resolve_workload_id(row, container_name)

            record = {
                "business_key": self._make_business_key(source_vuln_id),
                "source_vuln_id": source_vuln_id,
                "vuln_name": self._cell(row, "漏洞名称"),
                "cve_number": self._cell(row, "CVE编号"),
                "cve_base": cve_base or "",
                "vuln_address": self._cell(row, "漏洞地址"),
                "fix_urgency": self._cell(row, "修复紧急度"),
                "container_name": container_name,
                "container_id": self._cell(row, "容器ID"),
                "workload_id": workload_id,
                "image_name": self._cell(row, "镜像名称"),
                "software": software or "",
                "jar_path": self.extract_path(desc) or "",
                "asset_id": self._cell_any(row, "影响资产ID ", "影响资产ID"),
                "asset_ip_public": self._cell(row, "影响资产IP（公网）"),
                "asset_ip": self._cell(row, "影响资产IP（私网）"),
                "asset_remark": self._cell(row, "影响资产备注名称"),
                "group_name": self._cell(row, "分组"),
                "group_id": self._cell(row, "分组ID"),
                "cluster_name": self._cell(row, "集群名称"),
                "cluster_id": self._cell(row, "集群ID"),
                "namespace": self._cell(row, "命名空间"),
                "vuln_description": self._cell(row, "漏洞说明") if not pd.isna(desc) else "",
                "scan_type": self._cell(row, "扫描类型"),
                "fix_suggestion": self._cell(row, "修复建议"),
                "scanner_status": self._cell(row, "漏洞状态"),
                "first_seen_at": self._cell(row, "首次发现时间"),
                "last_seen_at": self._cell(row, "最近一次发现时间"),
            }
            # 附加指纹信息
            record["identity_key"] = self.identity_key_hash(self.compute_identity_key(record))
            records.append(record)

        return records

    # ── 身份指纹 ──────────────────────────────────────────────────

    def compute_identity_key(self, record: dict) -> str:
        """阿里云安全中心身份指纹：CVE_base + 工作负载 + 软件 (+ jar_path)。

        平台漏洞ID 为流水号会变化，不能作为同一性依据。
        """
        cve = self._norm(record.get("cve_base")) or self._norm(record.get("cve_number"))
        workload = (
            self._norm(record.get("workload_id"))
            or self._norm(record.get("container_id"))
            or self._norm(record.get("container_name"))
        )
        software = self._norm(record.get("software"))
        jar_path = self._norm(record.get("jar_path"))

        if not cve and not software:
            import hashlib
            fallback = "|".join(
                filter(None, [
                    self._norm(record.get("vuln_name")),
                    self._norm(record.get("image_name")),
                    self._norm(record.get("asset_ip")),
                ])
            )
            if fallback:
                return f"fb:{hashlib.sha256(fallback.encode()).hexdigest()[:24]}"
            return f"fb:{hashlib.sha256(self._norm(record.get('source_vuln_id')).encode()).hexdigest()[:24]}"

        parts = [cve, workload, software]
        if jar_path:
            parts.append(jar_path)
        return "|".join(parts)

    # ── 可选覆盖 ──────────────────────────────────────────────────

    @property
    def long_text_labels(self) -> frozenset[str]:
        return frozenset({
            "漏洞说明", "修复建议", "CVE编号", "扩展信息",
            "标签", "修复原因", "漏洞地址", "镜像名称",
            "影响资产备注名称",
        })

    # ── 内部方法 ──────────────────────────────────────────────────

    @staticmethod
    def _make_business_key(source_vuln_id: str | None) -> str:
        if source_vuln_id and str(source_vuln_id).strip():
            return f"id:{str(source_vuln_id).strip()}"
        return f"manual:{uuid.uuid4().hex}"

    def _resolve_container_name(self, row: pd.Series, desc) -> str:
        name = self._cell(row, "容器名称")
        if name:
            return name
        return self.extract_container_name_from_desc(desc) or ""

    def _resolve_workload_id(self, row: pd.Series, container_name: str = "") -> str:
        if container_name:
            return container_name
        for col in ("工作负载ID", "容器ID", "容器名称"):
            v = self._cell(row, col)
            if v:
                return v
        return ""
