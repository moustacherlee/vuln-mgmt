# -*- coding: utf-8 -*-
"""Rapid7 InsightVM / Nexpose 平台适配器。

Rapid7 是传统漏洞扫描器，以资产为中心输出每个 IP:Port 上发现的漏洞。
输入格式：CSV（Rapid7 InsightVM/Nexpose 报告导出）。

身份指纹（同一漏洞判定）：
    SHA256(Asset IP Address | Service Port | Vulnerability Title | CVE URLs)

设计理由：
    - Asset IP Address：漏洞所在资产的 IP 地址
    - Service Port：漏洞所在的端口（同一 IP 不同端口 = 不同服务 = 不同漏洞实例）
    - Vulnerability Title：漏洞名称/标题
    - CVE URLs：CVE 引用链接（提取 CVE 编号作为稳定锚点）
    - 四者组合确保同一漏洞在同一资产上跨扫描去重

关键特征：
    1. CSV 输入（文件通常较大，50MB+）
    2. 以资产 IP + 端口为定位维度
    3. 包含 CVSS 评分、风险评分等多维度严重性指标
    4. 包含漏洞验证证明（Proof）和修复方案（Solution）
    5. 支持 PCI 合规状态标记
"""
from __future__ import annotations

import csv
import io
import re
import uuid
from typing import Any

from app.platforms.base import BasePlatform


class Rapid7Platform(BasePlatform):
    """Rapid7 InsightVM / Nexpose 适配器。"""

    # ── 平台元数据 ────────────────────────────────────────────────

    @property
    def platform_id(self) -> str:
        return "rapid7"

    @property
    def platform_name(self) -> str:
        return "Rapid7 InsightVM"

    # ── 列名映射（24 列 → 内部字段） ─────────────────────────────

    @property
    def field_labels(self) -> dict[str, list[str]]:
        return {
            # 资产信息
            "asset_ip": ["Asset IP Address"],                    # 资产 IP 地址
            "asset_name": ["Asset Names"],                      # 资产名称/主机名
            "asset_mac": ["Asset MAC Addresses"],               # 资产 MAC 地址
            "asset_os": ["Asset OS Name"],                      # 操作系统名称
            "asset_os_version": ["Asset OS Version"],           # 操作系统版本
            # 漏洞核心信息
            "vuln_name": ["Vulnerability Title"],               # 漏洞标题
            "vuln_description": ["Vulnerability Description"],  # 漏洞描述
            "vuln_proof": ["Vulnerability Proof"],              # 漏洞验证证明
            "fix_suggestion": ["Vulnerability Solution"],       # 修复方案
            # CVE 与参考
            "cve_urls": ["Vulnerability CVE URLs"],             # CVE URL 链接
            "reference_urls": ["Vulnerability Reference URLs"], # 参考链接
            # 端口
            "service_port": ["Service Port"],                   # 服务端口
            # 严重程度（多维度）
            "severity_level": ["Vulnerability Severity Level"], # 严重级别（数值）
            "risk_score": ["Vulnerability Risk Score"],         # 风险评分
            "cvssv3_score": ["Vulnerability CVSSv3 Score"],     # CVSSv3 评分
            # 时间维度
            "published_date": ["Vulnerability Published Date"], # CVE 发布日期
            "test_date": ["Vulnerability Test Date"],           # 测试日期
            "vulnerable_since": ["Vulnerable Since"],           # 漏洞存在起始时间
            "vulnerability_age": ["Vulnerability Age"],         # 漏洞存在时长
            # 合规
            "pci_compliance": ["Vulnerability PCI Compliance Status"],  # PCI 合规状态
            # 扫描信息
            "scan_id": ["Scan ID"],                             # 扫描 ID
            "scan_template": ["Scan Template Name"],            # 扫描模板名称
        }

    # ── 文件检测 ──────────────────────────────────────────────────

    def detect(self, headers: list[str]) -> bool:
        """Rapid7 CSV 特征：同时包含 Asset IP Address + Vulnerability Title + Scan ID。"""
        clean = {h.strip() for h in headers}
        required = {"Asset IP Address", "Vulnerability Title", "Scan ID"}
        return len(required & clean) >= 3

    # ── 解析逻辑 ──────────────────────────────────────────────────

    def parse_excel(self, content: bytes) -> list[dict]:
        """解析 Rapid7 导出文件。

        虽然方法名为 parse_excel（基类约定），
        Rapid7 主要使用 CSV 格式，同时兼容 Excel 格式。
        """
        # 按字节签名检测：以 'Asset IP Address' 开头则为 CSV（含 BOM 前缀）
        if content[:3] == b'\xef\xbb\xbf':
            # UTF-8 BOM + CSV
            if b'Asset IP Address' in content[3:200]:
                return self._parse_csv(content)
        elif content[:18] in (b'Asset IP Address,', b'Asset IP Address\t'):
            return self._parse_csv(content)
        # 尝试 Excel（仅当看起来不像 CSV 文本时）
        if b',' in content[:500] or b'\t' in content[:500]:
            return self._parse_csv(content)
        try:
            import pandas as pd
            from io import BytesIO
            df = pd.read_excel(BytesIO(content))
            return self._parse_dataframe(df)
        except Exception:
            return self._parse_csv(content)

    def _parse_csv(self, content: bytes) -> list[dict]:
        """核心 CSV 解析逻辑 — 自动检测编码，流式读取。"""
        text = None
        # 按优先级尝试常见编码
        for encoding in ("utf-8-sig", "utf-8", "gb18030", "gbk", "gb2312", "cp1252", "latin-1"):
            try:
                text = content.decode(encoding)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if text is None:
            raise ValueError("无法识别 Rapid7 CSV 文件编码，请另存为 UTF-8 后重新上传")

        reader = csv.DictReader(io.StringIO(text))
        records: list[dict] = []

        for row in reader:
            # 核心标识字段
            asset_ip = (row.get("Asset IP Address") or "").strip()
            service_port = (row.get("Service Port") or "").strip()
            vuln_title = (row.get("Vulnerability Title") or "").strip()
            cve_urls = (row.get("Vulnerability CVE URLs") or "").strip()

            # 从 CVE URL 中提取 CVE 编号
            cve_number = self._extract_cve_from_urls(cve_urls)
            cve_base = self._extract_primary_cve(cve_number)

            # 归一化严重级别（Rapid7 使用 1-5 数值，转为描述）
            severity_level = self._cell_safe(row, "Vulnerability Severity Level")
            severity = self._map_severity(severity_level)

            record = {
                # 唯一标识
                "business_key": self._make_business_key(asset_ip, service_port, vuln_title, cve_number),
                "source_vuln_id": self._make_source_id(asset_ip, service_port, vuln_title),
                # 漏洞信息
                "vuln_name": vuln_title,
                "cve_number": cve_number or "",
                "cve_base": cve_base or "",
                "vuln_description": self._cell_safe(row, "Vulnerability Description"),
                "vuln_proof": self._cell_safe(row, "Vulnerability Proof"),
                "fix_suggestion": self._cell_safe(row, "Vulnerability Solution"),
                "cve_urls": cve_urls,
                "reference_urls": self._cell_safe(row, "Vulnerability Reference URLs"),
                # 资产信息
                "asset_ip": asset_ip,
                "asset_name": self._cell_safe(row, "Asset Names"),
                "asset_mac": self._cell_safe(row, "Asset MAC Addresses"),
                "asset_os": self._cell_safe(row, "Asset OS Name"),
                "asset_os_version": self._cell_safe(row, "Asset OS Version"),
                # 端口
                "service_port": service_port,
                # 严重程度
                "severity_level": severity_level,
                "severity": severity,
                "risk_score": self._cell_safe(row, "Vulnerability Risk Score"),
                "cvssv3_score": self._cell_safe(row, "Vulnerability CVSSv3 Score"),
                # 时间
                "published_date": self._normalize_date(self._cell_safe(row, "Vulnerability Published Date")),
                "test_date": self._normalize_date(self._cell_safe(row, "Vulnerability Test Date")),
                "first_seen_at": self._normalize_date(self._cell_safe(row, "Vulnerable Since")),
                "last_seen_at": self._normalize_date(self._cell_safe(row, "Vulnerability Test Date")),
                "vulnerable_since": self._normalize_date(self._cell_safe(row, "Vulnerable Since")),
                "vulnerability_age": self._cell_safe(row, "Vulnerability Age"),
                # 合规
                "pci_compliance": self._cell_safe(row, "Vulnerability PCI Compliance Status"),
                # 扫描信息
                "scan_id": self._cell_safe(row, "Scan ID"),
                "scan_template": self._cell_safe(row, "Scan Template Name"),
                # 扫描方式
                "scan_type": "rapid7",
                # 状态：初始导入统一标记新的
                "scanner_status": "Open",
            }
            # 附加指纹
            record["identity_key"] = self.identity_key_hash(
                self.compute_identity_key(record)
            )
            records.append(record)

        return records

    def _parse_dataframe(self, df) -> list[dict]:
        """从 pandas DataFrame 解析（Excel 格式后备）。"""
        records: list[dict] = []

        for _, row in df.iterrows():
            asset_ip = self._cell(row, "Asset IP Address")
            service_port = self._cell(row, "Service Port")
            vuln_title = self._cell(row, "Vulnerability Title")
            cve_urls = self._cell(row, "Vulnerability CVE URLs")

            cve_number = self._extract_cve_from_urls(cve_urls)
            cve_base = self._extract_primary_cve(cve_number)

            record = {
                "business_key": self._make_business_key(asset_ip, service_port, vuln_title, cve_number),
                "source_vuln_id": self._make_source_id(asset_ip, service_port, vuln_title),
                "vuln_name": vuln_title,
                "cve_number": cve_number or "",
                "cve_base": cve_base or "",
                "vuln_description": self._cell(row, "Vulnerability Description"),
                "vuln_proof": self._cell(row, "Vulnerability Proof"),
                "fix_suggestion": self._cell(row, "Vulnerability Solution"),
                "cve_urls": cve_urls,
                "reference_urls": self._cell(row, "Vulnerability Reference URLs"),
                "asset_ip": asset_ip,
                "asset_name": self._cell(row, "Asset Names"),
                "asset_mac": self._cell(row, "Asset MAC Addresses"),
                "asset_os": self._cell(row, "Asset OS Name"),
                "asset_os_version": self._cell(row, "Asset OS Version"),
                "service_port": service_port,
                "severity_level": self._cell(row, "Vulnerability Severity Level"),
                "severity": self._map_severity(self._cell(row, "Vulnerability Severity Level")),
                "risk_score": self._cell(row, "Vulnerability Risk Score"),
                "cvssv3_score": self._cell(row, "Vulnerability CVSSv3 Score"),
                "published_date": self._normalize_date(self._cell(row, "Vulnerability Published Date")),
                "test_date": self._normalize_date(self._cell(row, "Vulnerability Test Date")),
                "first_seen_at": self._normalize_date(self._cell(row, "Vulnerable Since")),
                "last_seen_at": self._normalize_date(self._cell(row, "Vulnerability Test Date")),
                "vulnerable_since": self._normalize_date(self._cell(row, "Vulnerable Since")),
                "vulnerability_age": self._cell(row, "Vulnerability Age"),
                "pci_compliance": self._cell(row, "Vulnerability PCI Compliance Status"),
                "scan_id": self._cell(row, "Scan ID"),
                "scan_template": self._cell(row, "Scan Template Name"),
                "scan_type": "rapid7",
                "scanner_status": "Open",
            }
            record["identity_key"] = self.identity_key_hash(
                self.compute_identity_key(record)
            )
            records.append(record)

        return records

    # ── 身份指纹 ──────────────────────────────────────────────────

    def compute_identity_key(self, record: dict) -> str:
        """Rapid7 身份指纹：Asset IP + Port + Vuln Title + CVE。

        同一漏洞定义：
            同一资产 IP + 同一端口 + 同一漏洞名称 + 同一 CVE 集合。

        这意味着：
            - 同一 IP 不同端口 → 不同漏洞实例（不同服务）
            - 同一 IP 同一端口、不同漏洞名称 → 不同漏洞
            - 同一 IP 同一端口、同一漏洞名称 → 同一漏洞（跨扫描去重）

        兜底策略：
            若无 CVE，则用 Asset IP + Port + Title 匹配。
            若连 Title 都没有，则用 Source ID 兜底。
        """
        ip = self._norm(record.get("asset_ip"))
        port = self._norm(record.get("service_port"))
        title = self._norm(record.get("vuln_name"))
        cve = self._norm(record.get("cve_number"))

        # 主指纹：IP + Port + Title + CVE
        if ip and title:
            parts = [ip, port, title]
            if cve:
                parts.append(cve)
            return "|".join(parts)

        # 降级：IP + Port + Title（无 CVE 场景）
        if ip and title:
            return f"{ip}|{port}|{title}"

        # 最终兜底
        import hashlib
        fallback = record.get("business_key", "") or uuid.uuid4().hex
        return f"r7_fb:{hashlib.sha256(fallback.encode()).hexdigest()[:24]}"

    # ── 可选覆盖 ──────────────────────────────────────────────────

    @property
    def long_text_labels(self) -> frozenset[str]:
        return frozenset({
            "Vulnerability Title", "Vulnerability Description",
            "Vulnerability Proof", "Vulnerability Solution",
            "Vulnerability CVE URLs", "Vulnerability Reference URLs",
            "Asset Names",
        })

    def infer_sql_type(self, label: str, max_len: int = 0) -> str:
        """根据列名推断 SQL 类型。"""
        if label.strip() in self.long_text_labels or max_len > 512:
            return "TEXT"
        # 数值型列
        if label.strip() in {
            "Vulnerability Severity Level", "Vulnerability Risk Score",
            "Vulnerability CVSSv3 Score", "Service Port",
        }:
            return "VARCHAR(32)"
        # IP 地址
        if label.strip() == "Asset IP Address":
            return "VARCHAR(64)"
        # MAC 地址
        if label.strip() == "Asset MAC Addresses":
            return "VARCHAR(128)"
        # 日期类
        if label.strip() in {
            "Vulnerability Published Date", "Vulnerability Test Date",
            "Vulnerable Since", "Vulnerability Age",
        }:
            return "VARCHAR(64)"
        return "VARCHAR(512)"

    # ── 内部方法 ──────────────────────────────────────────────────

    @staticmethod
    def _make_business_key(asset_ip: str, port: str, title: str, cve: str | None) -> str:
        """生成业务唯一键。"""
        key_parts = [asset_ip, port, title]
        if cve:
            key_parts.append(cve)
        return f"r7:{'|'.join(key_parts)}"

    @staticmethod
    def _make_source_id(asset_ip: str, port: str, title: str) -> str:
        """生成简短 Source ID。"""
        import hashlib
        raw = f"{asset_ip}|{port}|{title}"
        return f"r7-{hashlib.sha256(raw.encode()).hexdigest()[:16]}"

    @staticmethod
    def _cell_safe(row: dict, col: str, default: str = "") -> str:
        """从 CSV dict 行安全取值。"""
        val = row.get(col)
        if val is None:
            return default
        s = str(val).strip()
        return default if s.lower() in ("nan", "none", "<na>", "") else s

    @staticmethod
    def _extract_cve_from_urls(cve_urls: str) -> str:
        """从 CVE URL 列表中提取 CVE 编号。

        输入示例：
            https://nvd.nist.gov/vuln/detail/CVE-2021-1234
            https://www.cve.org/CVERecord?id=CVE-2021-5678

        输出：按逗号或换行分隔的 CVE 编号
        """
        if not cve_urls:
            return ""
        # 从 URL 中提取 CVE 编号
        cve_pattern = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
        matches = cve_pattern.findall(cve_urls)
        if matches:
            return ", ".join(sorted(set(matches)))
        return ""

    @staticmethod
    def _extract_primary_cve(cve_number: str) -> str:
        """提取主 CVE 基础编号（第一个）。"""
        if not cve_number:
            return ""
        cve_pattern = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
        match = cve_pattern.search(cve_number)
        return match.group(0) if match else ""

    @staticmethod
    def _map_severity(level: str) -> str:
        """将 Rapid7 严重级别映射为可读标签。

        Rapid7 InsightVM 使用两种严重级别格式：
            A. CVSS 评分 (0.0-10.0):
               0.0-3.9  → Low
               4.0-6.9  → Medium
               7.0-8.9  → High
               9.0-10.0 → Critical
            B. 文本标签: Low/Medium/High/Critical
            C. 旧版数值 1-5 (早期 Nexpose 版本):
               1 → Low, 2 → Medium, 3 → High, 4-5 → Critical
        """
        if not level:
            return ""
        level = level.strip()

        # 文本标签（直接返回）
        if level.lower() in ("low", "medium", "high", "critical"):
            return level.capitalize()

        # 尝试作为浮点数解析
        try:
            score = float(level)
            if score <= 3.9:
                return "Low"
            elif score <= 6.9:
                return "Medium"
            elif score <= 8.9:
                return "High"
            else:
                return "Critical"
        except ValueError:
            pass

        # 兜底：返回原值
        return level

    @staticmethod
    def _normalize_date(val: str) -> str:
        """归一化日期格式。

        支持格式：
            2015/2/1 → 2015-02-01
            2026/6/15 → 2026-06-15
            2021/4/20 → 2021-04-20
            Apr 20, 2021 → 2021-04-20
        """
        if not val:
            return ""
        val = val.strip()
        # 已经是 YYYY-MM-DD
        if len(val) == 10 and val[4] == "-":
            return val
        # YYYY/M/D → YYYY-MM-DD
        if "/" in val and len(val.split("/")) == 3:
            parts = val.split("/")
            try:
                return f"{int(parts[0]):04d}-{int(parts[1]):02d}-{int(parts[2]):02d}"
            except ValueError:
                pass
        # MMM DD, YYYY
        try:
            from datetime import datetime
            for fmt in ("%b %d, %Y", "%B %d, %Y", "%m/%d/%Y", "%Y/%m/%d"):
                try:
                    return datetime.strptime(val, fmt).strftime("%Y-%m-%d")
                except ValueError:
                    continue
        except Exception:
            pass
        return val
