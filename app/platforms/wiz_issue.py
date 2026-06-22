# -*- coding: utf-8 -*-
"""Wiz Issue 平台适配器。

Wiz Issue 是 Wiz 云安全平台的安全问题（Issue）导出，不同于 Wiz Findings（漏洞发现）。
Issue 涵盖：
- TOXIC_COMBINATION：有毒组合（如 EOL 软件 + 公网暴露）
- 云资源配置风险
- 合规问题
- 身份安全风险

输入格式：Excel (.xlsx)，Wiz 控制台 Issues 页面导出。

身份指纹（同一漏洞判定）：
    SHA256(Issue ID | Resource external ID | Control ID)

设计理由：
    - Issue ID 是 Wiz 为每个 Issue 生成的持久 UUID，跨扫描保持不变
    - Resource external ID 标识受影响的云资源（如 ECS 实例 ID）
    - Control ID 标识触发此 Issue 的安全控制/策略
    - 三者组合确保跨扫描去重的稳定性

与现有 wiz_findings 模块的区别：
    1. Issue 是高级安全问题，Findings 是 CVE 漏洞
    2. Issue 输入为 Excel，Findings 输入为 CSV
    3. Issue 关注资源+控制规则，Findings 关注 CVE+软件包+版本
    4. Issue 包含工单集成、风险/威胁分类等字段
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Any

import pandas as pd
from io import BytesIO

from app.platforms.base import BasePlatform


class WizIssuePlatform(BasePlatform):
    """Wiz Issue 适配器。"""

    # ── 平台元数据 ────────────────────────────────────────────────

    @property
    def platform_id(self) -> str:
        return "wiz_issue"

    @property
    def platform_name(self) -> str:
        return "Wiz Issue"

    # ── 列名映射（45 列 → 内部字段） ─────────────────────────────

    @property
    def field_labels(self) -> dict[str, list[str]]:
        return {
            # 核心标识
            "source_vuln_id": ["Issue ID"],                    # Wiz Issue UUID（持久）
            "vuln_name": ["Title"],                            # Issue 标题
            "control_id": ["Control ID"],                      # 触发此 Issue 的控制/策略 ID
            # 严重程度与状态
            "severity": ["Severity"],                          # INFORMATIONAL/LOW/MEDIUM/HIGH/CRITICAL
            "scanner_status": ["Status"],                      # OPEN / RESOLVED
            "issue_type": ["Type"],                            # TOXIC_COMBINATION / CONFIGURATION / ...
            # 描述
            "vuln_description": ["Description"],               # Issue 详细描述
            "fix_suggestion": ["Remediation Recommendation"],  # 修复建议
            "resolution": ["Resolution"],                      # 解决方案说明
            # 资源信息
            "asset_id": ["Resource external ID"],              # 云资源 ID（如 ECS 实例 ID）
            "asset_name": ["Resource Name"],                   # 资源名称
            "resource_type": ["Resource Type"],                # alibaba#ecsInstance 等
            "asset_region": ["Resource Region"],               # 资源区域
            "asset_os": ["Resource OS"],                       # 操作系统
            "cloud_platform": ["Resource Platform"],           # Alibaba / AWS / Azure
            "resource_status": ["Resource Status"],            # 资源运行状态
            "resource_json": ["Resource original JSON"],       # 资源原始 JSON
            "resource_vertex_id": ["Resource vertex ID"],      # Wiz 图数据库顶点 ID
            "provider_id": ["Provider ID"],                    # 云厂商资源 ID
            "gcp_full_resource_name": ["GCP Full Resource Name"],  # GCP 完整资源名
            # Kubernetes 上下文
            "cluster_name": ["Kubernetes Cluster"],            # K8s 集群名
            "namespace": ["Kubernetes Namespace"],             # K8s 命名空间
            "container_service": ["Container Service"],        # 容器服务
            # 业务上下文
            "subscription_id": ["Subscription ID"],            # Wiz 订阅 ID
            "subscription_name": ["Subscription Name"],        # Wiz 订阅名称
            "project_ids": ["Project IDs"],                    # 项目 ID 列表
            "project_names": ["Project Names"],                # 项目名称列表
            "resource_tags": ["Resource Tags"],                # 资源标签（JSON）
            # 风险与威胁分类
            "risks": ["Risks"],                                # 风险类别
            "threats": ["Threats"],                            # 威胁类别
            # 工单集成
            "ticket_urls": ["Ticket URLs"],                    # 关联工单链接
            "ticket_names": ["Ticket Names"],                  # 关联工单编号
            "ticket_external_ids": ["Ticket External IDs"],    # 工单系统外部 ID
            # 时间信息
            "first_seen_at": ["Created At"],                   # Issue 创建时间
            "last_seen_at": ["Updated At"],                    # Issue 最后更新时间
            "resolved_at": ["Resolved Time"],                  # 解决时间
            "reopened_at": ["Reopened At"],                    # 重开时间
            "status_changed_at": ["Status Changed At"],        # 状态变更时间
            "due_at": ["Due At"],                              # 修复截止时间
            # 链接
            "wiz_url": ["Wiz URL"],                            # Wiz 控制台 Issue 链接
            "cloud_provider_url": ["Cloud Provider URL"],      # 云厂商控制台链接
            # 其他
            "assignee": ["Assignee Name"],                     # 指派人
            "note": ["Note"],                                  # 备注
            "evidence": ["Evidence"],                          # 证据（JSON）
        }

    # ── 合法值 ──────────────────────────────────────────────────

    VALID_SEVERITIES = frozenset({
        "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL",
    })
    VALID_STATUSES = frozenset({
        "OPEN", "IN_PROGRESS", "RESOLVED", "REJECTED", "CLOSED",
    })

    @staticmethod
    def _normalize_severity(val: str) -> str:
        """规范化 Wiz 严重级别，过滤数据错位的无效值。"""
        if not val:
            return ""
        upper = val.strip().upper()
        if upper in WizIssuePlatform.VALID_SEVERITIES:
            return upper
        # 尝试从文本中提取已知严重级别
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            if sev in upper:
                return sev
        # 无法识别的值（可能为 Excel 单元格错位数据），返回空
        return ""

    @staticmethod
    def _normalize_status(val: str) -> str:
        """规范化 Wiz 状态值。"""
        if not val:
            return "OPEN"
        upper = val.strip().upper()
        if upper in WizIssuePlatform.VALID_STATUSES:
            return upper
        return "OPEN"  # 无法识别时默认 OPEN

    def detect(self, headers: list[str]) -> bool:
        """Wiz Issue Excel 特征：同时包含 Issue ID + Control ID + Resource Type。"""
        clean = {h.strip() for h in headers}
        required = {"Issue ID", "Control ID", "Resource Type", "Wiz URL"}
        return len(required & clean) >= 3

    # ── Excel 解析 ────────────────────────────────────────────────

    def parse_excel(self, content: bytes) -> list[dict]:
        """解析 Wiz Issue 导出文件（Excel 优先，CSV 后备）。"""
        # 字节特征检测：以 'Issue ID' 开头则为 CSV
        if content[:9] in (b'Issue ID,', b'Issue ID\t'):
            return self._parse_csv(content)
        # 尝试 Excel
        try:
            import pandas as pd
            from io import BytesIO
            df = pd.read_excel(BytesIO(content))
            return self._parse_dataframe(df)
        except Exception:
            pass
        # 后备：当 CSV 处理
        return self._parse_csv(content)

    def _parse_dataframe(self, df: pd.DataFrame) -> list[dict]:
        """从 pandas DataFrame 解析 Wiz Issue 记录。"""
        records: list[dict] = []

        for _, row in df.iterrows():
            # 核心标识
            issue_id = self._cell(row, "Issue ID")
            resource_external_id = self._cell(row, "Resource external ID")
            control_id = self._cell(row, "Control ID")

            # 提取 CVE 编号（Wiz Issue 的 Title 或 Description 中可能含 CVE）
            cve_number = self._extract_cve_from_row(row)
            cve_base = self.extract_cve_base(cve_number) if cve_number else ""

            # 解析 JSON 字段
            resource_tags = self._parse_json_field(row.get("Resource Tags"))
            evidence = self._parse_json_field(row.get("Evidence"))
            resource_json = self._parse_json_field(row.get("Resource original JSON"))

            record = {
                # 唯一标识
                "business_key": self._make_business_key(issue_id),
                "source_vuln_id": issue_id,
                # Issue 基本信息
                "vuln_name": self._cell(row, "Title"),
                "cve_number": cve_number or "",
                "cve_base": cve_base or "",
                "severity": self._normalize_severity(self._cell(row, "Severity")),
                "scanner_status": self._normalize_status(self._cell(row, "Status")),
                "issue_type": self._cell(row, "Type"),
                # 描述
                "vuln_description": self._cell(row, "Description"),
                "fix_suggestion": self._cell(row, "Remediation Recommendation"),
                "resolution": self._cell(row, "Resolution"),
                # 控制
                "control_id": control_id,
                # 资源信息
                "asset_id": resource_external_id,
                "asset_name": self._cell(row, "Resource Name"),
                "resource_type": self._cell(row, "Resource Type"),
                "asset_region": self._cell(row, "Resource Region"),
                "asset_os": self._cell(row, "Resource OS"),
                "cloud_platform": self._cell(row, "Resource Platform"),
                "resource_status": self._cell(row, "Resource Status"),
                "resource_json": resource_json,
                "resource_vertex_id": self._cell(row, "Resource vertex ID"),
                "provider_id": self._cell(row, "Provider ID"),
                "gcp_full_resource_name": self._cell(row, "GCP Full Resource Name"),
                # Kubernetes
                "cluster_name": self._cell(row, "Kubernetes Cluster"),
                "namespace": self._cell(row, "Kubernetes Namespace"),
                "container_service": self._cell(row, "Container Service"),
                # 业务上下文
                "subscription_id": self._cell(row, "Subscription ID"),
                "subscription_name": self._cell(row, "Subscription Name"),
                "project_ids": self._cell(row, "Project IDs"),
                "project_names": self._cell(row, "Project Names"),
                "resource_tags": resource_tags,
                # 风险与威胁
                "risks": self._cell(row, "Risks"),
                "threats": self._cell(row, "Threats"),
                # 工单
                "ticket_urls": self._cell(row, "Ticket URLs"),
                "ticket_names": self._cell(row, "Ticket Names"),
                "ticket_external_ids": self._cell(row, "Ticket External IDs"),
                # 时间
                "first_seen_at": self._normalize_iso_date(self._cell(row, "Created At")),
                "last_seen_at": self._normalize_iso_date(self._cell(row, "Updated At")),
                "resolved_at": self._normalize_iso_date(self._cell(row, "Resolved Time")),
                "reopened_at": self._normalize_iso_date(self._cell(row, "Reopened At")),
                "status_changed_at": self._normalize_iso_date(self._cell(row, "Status Changed At")),
                "due_at": self._normalize_iso_date(self._cell(row, "Due At")),
                # 链接
                "wiz_url": self._cell(row, "Wiz URL"),
                "cloud_provider_url": self._cell(row, "Cloud Provider URL"),
                # 其他
                "assignee": self._cell(row, "Assignee Name"),
                "note": self._cell(row, "Note"),
                "evidence": evidence,
                # 兼容容器名（K8s 场景）
                "container_name": self._cell(row, "Container Service") or self._cell(row, "Kubernetes Cluster") or "",
                # 扫描方式
                "scan_type": "wiz_issue",
            }
            # 附加指纹
            record["identity_key"] = self.identity_key_hash(
                self.compute_identity_key(record)
            )
            records.append(record)

        return records

    def _parse_csv(self, content: bytes) -> list[dict]:
        """CSV 格式后备解析。"""
        text = None
        for encoding in ("utf-8-sig", "utf-8", "gb18030", "gbk", "cp1252", "latin-1"):
            try:
                text = content.decode(encoding)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if text is None:
            raise ValueError("无法识别 Wiz Issue CSV 文件编码，请另存为 UTF-8 后重新上传")

        reader = csv.DictReader(io.StringIO(text))
        df = pd.DataFrame(list(reader))
        if df.empty:
            return []
        return self._parse_dataframe(df)

    # ── 身份指纹 ──────────────────────────────────────────────────

    def compute_identity_key(self, record: dict) -> str:
        """Wiz Issue 身份指纹：Issue ID + Resource external ID + Control ID。

        设计理由：
            - Issue ID：Wiz 为每个 Issue 分配的持久 UUID，跨扫描不变
            - Resource external ID：受影响的云资源标识（ECS 实例 ID 等）
            - Control ID：触发 Issue 的安全控制规则 ID
            - 三者组合确保同一 Issue 在不同扫描中正确去重

        兜底策略：
            若无 Issue ID，则用 vuln_name + asset_id + control_id 降级匹配。
        """
        issue_id = self._norm(record.get("source_vuln_id"))
        resource_id = self._norm(record.get("asset_id"))
        control_id = self._norm(record.get("control_id"))

        # 主指纹：Issue ID + Resource + Control
        if issue_id and resource_id and control_id:
            return f"wi:{issue_id}|{resource_id}|{control_id}"

        # 降级：Issue ID + Resource
        if issue_id and resource_id:
            return f"wi:{issue_id}|{resource_id}"

        # 进一步降级：Title + Resource + Control
        title = self._norm(record.get("vuln_name"))
        if title and resource_id:
            parts = ["wi", title, resource_id]
            if control_id:
                parts.append(control_id)
            return "|".join(parts)

        # 最终兜底：Source ID 或 UUID
        import hashlib
        fallback = issue_id or record.get("business_key", "") or uuid.uuid4().hex
        return f"wi_fb:{hashlib.sha256(fallback.encode()).hexdigest()[:24]}"

    # ── 可选覆盖 ──────────────────────────────────────────────────

    @property
    def long_text_labels(self) -> frozenset[str]:
        return frozenset({
            "Title", "Description", "Remediation Recommendation",
            "Resolution", "Note", "Evidence", "Resource original JSON",
            "Resource Tags", "Ticket URLs", "Ticket Names",
            "Ticket External IDs", "Wiz URL", "Cloud Provider URL",
            "Project IDs", "Project Names", "Risks", "Threats",
            "GCP Full Resource Name",
        })

    # ── 内部方法 ──────────────────────────────────────────────────

    @staticmethod
    def _make_business_key(source_id: str | None) -> str:
        if source_id and str(source_id).strip():
            return f"wi:{str(source_id).strip()}"
        return f"wi_manual:{uuid.uuid4().hex}"

    @staticmethod
    def _extract_cve_from_row(row: pd.Series) -> str | None:
        """从 Wiz Issue 行中提取可能的 CVE 编号。

        Wiz Issue 通常不直接关联 CVE（那是 Findings 的职责），
        但部分 Issue（如基于 CVE 的有毒组合）可能在 Title/Description 中包含 CVE 引用。
        """
        import re

        for field in ("Title", "Description"):
            val = row.get(field)
            if pd.isna(val) or not str(val).strip():
                continue
            matches = re.findall(r"CVE-\d{4}-\d{4,}", str(val), re.IGNORECASE)
            if matches:
                return ", ".join(sorted(set(matches)))
        return None

    @staticmethod
    def _parse_json_field(val: Any) -> str:
        """安全解析 JSON 字段为规范字符串。"""
        if val is None or (isinstance(val, float) and pd.isna(val)):
            return ""
        s = str(val).strip()
        if not s:
            return ""
        # 尝试美化 JSON
        try:
            parsed = json.loads(s)
            return json.dumps(parsed, ensure_ascii=False, separators=(",", ": "))
        except (json.JSONDecodeError, TypeError):
            return s

    @staticmethod
    def _normalize_iso_date(val: str) -> str:
        """将 Wiz ISO 时间戳（如 2026-04-19T04:04:24Z）归一化为日期格式。"""
        if not val:
            return ""
        val = val.strip()
        # 已经是纯日期
        if len(val) == 10 and val[4] == "-":
            return val
        # ISO 格式：2026-04-19T04:04:24Z → 2026-04-19
        if "T" in val:
            return val[:10]
        return val
