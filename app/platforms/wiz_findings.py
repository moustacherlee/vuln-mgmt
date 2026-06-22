# -*- coding: utf-8 -*-
"""Wiz Findings 平台适配器。

Wiz 导出的 Vulnerability Findings CSV 包含丰富的 CVE 元数据，
资产类型涵盖虚拟机（VIRTUAL_MACHINE）、容器镜像（CONTAINER_IMAGE）和
运行中容器（CONTAINER）三种维度。

身份指纹（同一漏洞判定）：
    SHA256(CVE + ResourceID + PackageName + Version + DetectionMethod)

ResourceID 按资产类型自适应选择：
    VIRTUAL_MACHINE → ProviderUniqueId (云资源实例ID)
    CONTAINER_IMAGE → ImageId (镜像 sha256 digest)
    CONTAINER       → ProviderUniqueId (容器运行时ID)
    fallback        → AssetID (Wiz 资产ID)

与阿里云安全中心模块的差异：
    1. 输入为 CSV（非 Excel）
    2. 身份锚点更精确：Wiz 直接提供资源ID + 组件 + 版本
    3. 三种资产类型各有不同的标识字段
    4. 附带 exploit/KEV 等威胁情报字段
"""
from __future__ import annotations

import csv
import io
import uuid
from typing import Any

from app.platforms.base import BasePlatform


class WizFindingsPlatform(BasePlatform):
    """Wiz Vulnerability Findings 适配器。"""

    # ── 平台元数据 ────────────────────────────────────────────────

    @property
    def platform_id(self) -> str:
        return "wiz_findings"

    @property
    def platform_name(self) -> str:
        return "Wiz Findings"

    # ── 列名映射（59列 → 内部字段） ─────────────────────────────────

    @property
    def field_labels(self) -> dict[str, list[str]]:
        return {
            # 核心标识
            "source_vuln_id": ["ID"],                     # Wiz Finding UUID
            "vuln_name": ["Name"],                        # CVE 编号
            "cve_number": ["Name"],                       # CVE 编号（同 vuln_name）
            # 资产信息（三维度）
            "asset_id": ["AssetID"],                      # Wiz 资产 UUID
            "asset_name": ["AssetName"],                  # 资产名称
            "asset_type": ["AssetType"],                  # VIRTUAL_MACHINE | CONTAINER_IMAGE | CONTAINER
            "provider_unique_id": ["ProviderUniqueId"],   # 云资源 ID（EC2 实例 / 容器运行时）
            "cloud_platform": ["CloudPlatform"],          # Alibaba / AWS / Azure / ...
            "cloud_url": ["CloudProviderURL"],            # 云控制台链接
            "asset_region": ["AssetRegion"],              # 区域
            # 容器/镜像扩展
            "image_id": ["ImageId"],                      # 镜像 sha256 digest
            "image_external_id": ["ImageExternalId"],     # 镜像外部标识符
            "pod_namespace": ["PodNamespace"],
            "pod_name": ["PodName"],
            "node_name": ["NodeName"],
            # 漏洞组件
            "software": ["DetailedName"],                 # 受影响组件名称
            "version": ["Version"],                       # 当前安装版本
            "fixed_version": ["FixedVersion"],            # 修复版本
            "detection_method": ["DetectionMethod"],      # OS | Package | Library | FilePath
            "location_path": ["LocationPath"],            # 文件路径（FilePath 检测方式时）
            # 描述与修复
            "vuln_description": ["Description"],          # Wiz 生成的描述（含包名、版本、修复建议）
            "fix_suggestion": ["Remediation"],            # 修复命令
            "cve_description": ["CVEDescription"],        # CVE 原始描述
            # 严重程度（多维度）
            "severity": ["Severity"],                     # Wiz 综合严重度
            "vendor_severity": ["VendorSeverity"],        # 厂商评分
            "nvd_severity": ["NvdSeverity"],              # NVD 评分
            "cvss_severity": ["CVSSSeverity"],           # CVSS 评级
            "score": ["Score"],                           # Wiz 综合评分
            "exploitability_score": ["ExploitabilityScore"],
            "impact_score": ["ImpactScore"],
            # 威胁情报
            "has_exploit": ["HasExploit"],                # 是否有公开 Exploit
            "has_cisa_kev": ["HasCisaKevExploit"],        # 是否在 CISA KEV 目录
            # 状态
            "scanner_status": ["FindingStatus"],          # Open / Resolved
            "first_seen_at": ["FirstDetected"],
            "last_seen_at": ["LastDetected"],
            "resolved_at": ["ResolvedAt"],
            # 环境
            "operating_system": ["OperatingSystem"],
            "asset_ip": ["IpAddresses"],
            "runtime": ["Runtime"],
            # 业务上下文
            "projects": ["Projects"],                     # 所属项目（分号分隔）
            "subscription_name": ["SubscriptionName"],
            "tags": ["Tags"],                             # JSON 格式标签
            # 关联 Issues
            "critical_issues": ["CriticalRelatedIssuesCount"],
            "high_issues": ["HighRelatedIssuesCount"],
            "medium_issues": ["MediumRelatedIssuesCount"],
            "low_issues": ["LowRelatedIssuesCount"],
            # 扫描方式
            "scan_type": ["DetectionMethod"],             # 复用以区分 OS/Package/Library
            # 额外链接
            "link": ["Link"],                             # 参考链接
            "wiz_url": ["WizURL"],                       # Wiz 控制台链接
        }

    # ── 文件检测 ──────────────────────────────────────────────────

    def detect(self, headers: list[str]) -> bool:
        """Wiz CSV 特征：包含 ID + WizURL + Name + DetailedName + AssetType 等列。"""
        clean = {h.strip() for h in headers}
        required = {"ID", "WizURL", "Name", "DetailedName", "AssetType", "DetectionMethod"}
        return len(required & clean) >= 4

    # ── 解析逻辑 ──────────────────────────────────────────────────

    def parse_excel(self, content: bytes) -> list[dict]:
        """解析 Wiz Findings 导出文件（CSV 优先，Excel 后备）。"""
        # 字节特征检测：以 'ID' 或 BOM 开头则为 CSV
        if content[:2] in (b'ID', b'\xef\xbb', b'\xff\xfe'):
            return self._parse_csv(content)
        # 尝试 Excel，失败则当 CSV 处理
        try:
            import pandas as pd
            from io import BytesIO
            pd.read_excel(BytesIO(content))
        except Exception:
            pass
        return self._parse_csv(content)

    def _parse_csv(self, content: bytes) -> list[dict]:
        """核心 CSV 解析逻辑 — 自动检测编码。"""
        # 按优先级尝试常见编码（BOM 优先，然后 UTF-8，再 GB/Windows 中文编码）
        text = None
        for encoding in ("utf-8-sig", "utf-8", "gb18030", "gbk", "gb2312", "cp1252", "latin-1"):
            try:
                text = content.decode(encoding)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if text is None:
            raise ValueError("无法识别文件编码，请将 CSV 另存为 UTF-8 格式后重新上传")

        reader = csv.DictReader(io.StringIO(text))
        records: list[dict] = []

        for row in reader:
            # 确定资源唯一标识（按资产类型自适应）
            resource_id = self._resolve_resource_id(row)

            record = {
                # 唯一标识
                "business_key": self._make_business_key(row.get("ID", "")),
                "source_vuln_id": (row.get("ID") or "").strip(),
                # CVE
                "vuln_name": (row.get("Name") or "").strip(),
                "cve_number": (row.get("Name") or "").strip(),
                "cve_base": self.extract_cve_base(row.get("Name")),
                # 资产
                "asset_id": (row.get("AssetID") or "").strip(),
                "asset_name": (row.get("AssetName") or "").strip(),
                "asset_type": (row.get("AssetType") or "").strip(),
                "asset_region": (row.get("AssetRegion") or "").strip(),
                "provider_unique_id": (row.get("ProviderUniqueId") or "").strip(),
                "cloud_platform": (row.get("CloudPlatform") or "").strip(),
                "cloud_url": (row.get("CloudProviderURL") or "").strip(),
                # 容器/镜像
                "image_id": (row.get("ImageId") or "").strip(),
                "image_external_id": (row.get("ImageExternalId") or "").strip(),
                "pod_namespace": (row.get("PodNamespace") or "").strip(),
                "pod_name": (row.get("PodName") or "").strip(),
                "node_name": (row.get("NodeName") or "").strip(),
                # 组件
                "software": (row.get("DetailedName") or "").strip(),
                "version": (row.get("Version") or "").strip(),
                "fixed_version": (row.get("FixedVersion") or "").strip(),
                "detection_method": (row.get("DetectionMethod") or "").strip(),
                "location_path": (row.get("LocationPath") or "").strip(),
                # 描述
                "vuln_description": (row.get("Description") or "").strip(),
                "fix_suggestion": (row.get("Remediation") or "").strip(),
                "cve_description": (row.get("CVEDescription") or "").strip(),
                # 严重程度
                "severity": (row.get("Severity") or "").strip(),
                "vendor_severity": (row.get("VendorSeverity") or "").strip(),
                "nvd_severity": (row.get("NvdSeverity") or "").strip(),
                "cvss_severity": (row.get("CVSSSeverity") or "").strip(),
                "score": (row.get("Score") or "").strip(),
                "exploitability_score": (row.get("ExploitabilityScore") or "").strip(),
                "impact_score": (row.get("ImpactScore") or "").strip(),
                # 威胁情报
                "has_exploit": (row.get("HasExploit") or "").strip(),
                "has_cisa_kev": (row.get("HasCisaKevExploit") or "").strip(),
                # 状态
                "scanner_status": (row.get("FindingStatus") or "").strip(),
                "first_seen_at": (row.get("FirstDetected") or "").strip(),
                "last_seen_at": (row.get("LastDetected") or "").strip(),
                "resolved_at": (row.get("ResolvedAt") or "").strip(),
                # 环境
                "operating_system": (row.get("OperatingSystem") or "").strip(),
                "asset_ip": (row.get("IpAddresses") or "").strip(),
                "runtime": (row.get("Runtime") or "").strip(),
                # 业务
                "projects": (row.get("Projects") or "").strip(),
                "subscription_name": (row.get("SubscriptionName") or "").strip(),
                "tags": (row.get("Tags") or "").strip(),
                # 关联
                "critical_issues": (row.get("CriticalRelatedIssuesCount") or "").strip(),
                "high_issues": (row.get("HighRelatedIssuesCount") or "").strip(),
                "medium_issues": (row.get("MediumRelatedIssuesCount") or "").strip(),
                "low_issues": (row.get("LowRelatedIssuesCount") or "").strip(),
                # 外部链接
                "link": (row.get("Link") or "").strip(),
                "wiz_url": (row.get("WizURL") or "").strip(),
                # 扫描方式
                "scan_type": (row.get("DetectionMethod") or "").strip(),
                # 容器名（兼容扫描对账）
                "container_name": (
                    (row.get("PodName") or row.get("ImageId") or row.get("AssetName") or "").strip()
                ),
                # 指纹
                "resource_id": resource_id,
            }
            # 生成身份指纹
            record["identity_key"] = self.identity_key_hash(
                self.compute_identity_key(record)
            )
            records.append(record)

        return records

    # ── 身份指纹 ──────────────────────────────────────────────────

    def compute_identity_key(self, record: dict) -> str:
        """Wiz 身份指纹：
            CVE + ResourceID + Package + Version + DetectionMethod + LocationPath

        同一漏洞定义：
            同一 CVE 编号、影响同一资源上的同一软件包、当前版本相同、
            检测方式相同、且（FilePath 方式时）文件路径相同。

        LocationPath 的作用：
            FilePath 检测方式下，同一个 DLL/二进制可能分布在多个路径，
            每个路径视为独立发现（修复方式可能不同）。Package/OS/Library
            检测方式下 LocationPath 通常为空，不影响去重。
        """
        cve = self._norm(record.get("vuln_name")) or self._norm(record.get("cve_number"))
        resource = self._norm(record.get("resource_id"))
        pkg = self._norm(record.get("software"))
        ver = self._norm(record.get("version"))
        method = self._norm(record.get("detection_method"))
        location = self._norm(record.get("location_path"))

        if not cve or not resource:
            import hashlib
            fallback = (record.get("source_vuln_id") or uuid.uuid4().hex)
            return f"wiz_fb:{hashlib.sha256(fallback.encode()).hexdigest()[:24]}"

        parts = [cve, resource, pkg, ver, method]
        if location:
            parts.append(location)
        return "|".join(parts)

    # ── 检测特征 ──────────────────────────────────────────────────

    @property
    def long_text_labels(self) -> frozenset[str]:
        return frozenset({
            "Description", "CVEDescription", "Remediation",
            "LocationPath", "Projects", "Tags", "Link", "WizURL",
            "CloudProviderURL", "Name",
        })

    # ── 内部方法 ──────────────────────────────────────────────────

    @staticmethod
    def _make_business_key(source_id: str | None) -> str:
        if source_id and str(source_id).strip():
            return f"wiz:{str(source_id).strip()}"
        return f"wiz_manual:{uuid.uuid4().hex}"

    @staticmethod
    def _resolve_resource_id(row: dict) -> str:
        """按资产类型选择最佳资源标识。

        优先级：
            VIRTUAL_MACHINE → ProviderUniqueId (云实例ID)
            CONTAINER_IMAGE → ImageId (sha256)
            CONTAINER       → ProviderUniqueId (容器运行时ID)
            fallback        → AssetID (Wiz 资产UUID)
        """
        asset_type = (row.get("AssetType") or "").strip()

        if asset_type == "VIRTUAL_MACHINE":
            prov = (row.get("ProviderUniqueId") or "").strip()
            if prov:
                return prov

        if asset_type == "CONTAINER_IMAGE":
            img = (row.get("ImageId") or "").strip()
            if img:
                return img

        if asset_type == "CONTAINER":
            prov = (row.get("ProviderUniqueId") or "").strip()
            if prov:
                return prov

        # fallback
        for key in ("ProviderUniqueId", "ImageId", "AssetID"):
            val = (row.get(key) or "").strip()
            if val:
                return val

        return (row.get("ID") or "").strip()
