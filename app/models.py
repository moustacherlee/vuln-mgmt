from datetime import datetime
import uuid

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.config import STATUS_NEW
from app.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="editor", nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("business_key", name="uq_business_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    business_key: Mapped[str] = mapped_column(String(512), nullable=False, index=True)

    source_vuln_id: Mapped[str | None] = mapped_column(String(64), index=True)
    vuln_name: Mapped[str | None] = mapped_column(String(512))
    cve_number: Mapped[str | None] = mapped_column(Text)
    cve_base: Mapped[str | None] = mapped_column(String(128), index=True)
    container_name: Mapped[str | None] = mapped_column(String(512), index=True)
    container_id: Mapped[str | None] = mapped_column(String(512))
    workload_id: Mapped[str | None] = mapped_column(String(512))
    image_name: Mapped[str | None] = mapped_column(String(512))
    software: Mapped[str | None] = mapped_column(String(256))
    jar_path: Mapped[str | None] = mapped_column(String(512))
    asset_id: Mapped[str | None] = mapped_column(String(128))
    asset_ip: Mapped[str | None] = mapped_column(String(64))
    cluster_name: Mapped[str | None] = mapped_column(String(128))
    cluster_id: Mapped[str | None] = mapped_column(String(128))
    namespace: Mapped[str | None] = mapped_column(String(128))
    vuln_address: Mapped[str | None] = mapped_column(String(512))
    fix_urgency: Mapped[str | None] = mapped_column(String(64))
    asset_ip_public: Mapped[str | None] = mapped_column(String(64))
    asset_remark: Mapped[str | None] = mapped_column(String(256))
    group_name: Mapped[str | None] = mapped_column(String(128))
    group_id: Mapped[str | None] = mapped_column(String(128))
    vuln_description: Mapped[str | None] = mapped_column(Text)
    scan_type: Mapped[str | None] = mapped_column(String(32))
    fix_suggestion: Mapped[str | None] = mapped_column(Text)
    scanner_status: Mapped[str | None] = mapped_column(String(64))

    identity_key: Mapped[str | None] = mapped_column(String(64), index=True)  # 存数据指纹 SHA256（_fingerprint）

    status: Mapped[str] = mapped_column(String(64), default=STATUS_NEW, index=True)
    remark: Mapped[str | None] = mapped_column(Text)
    assignee: Mapped[str | None] = mapped_column(String(64))
    priority: Mapped[str | None] = mapped_column(String(16))

    first_seen_at: Mapped[str | None] = mapped_column(String(32))
    last_seen_at: Mapped[str | None] = mapped_column(String(32))
    closed_at: Mapped[str | None] = mapped_column(String(32))

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, index=True
    )


class ImportBatch(Base):
    __tablename__ = "import_batches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    filename: Mapped[str] = mapped_column(String(256), nullable=False)
    system_slug: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    total_in_file: Mapped[int] = mapped_column(Integer, default=0)
    new_added: Mapped[int] = mapped_column(Integer, default=0)
    closed: Mapped[int] = mapped_column(Integer, default=0)
    unchanged: Mapped[int] = mapped_column(Integer, default=0)
    updated: Mapped[int] = mapped_column(Integer, default=0)
    reopened: Mapped[int] = mapped_column(Integer, default=0)
    still_active: Mapped[int] = mapped_column(Integer, default=0)
    reconcile_ok: Mapped[bool | None] = mapped_column(default=None)
    reconcile_diff: Mapped[int | None] = mapped_column(Integer, default=None)
    reconcile_message: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)


class ImportStaging(Base):
    """导入暂存表，用于 SQL 批量比对。"""

    __tablename__ = "import_staging"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    business_key: Mapped[str] = mapped_column(String(512), nullable=False, index=True)

    source_vuln_id: Mapped[str | None] = mapped_column(String(64))
    vuln_name: Mapped[str | None] = mapped_column(String(512))
    cve_number: Mapped[str | None] = mapped_column(Text)
    cve_base: Mapped[str | None] = mapped_column(String(128))
    container_name: Mapped[str | None] = mapped_column(String(512))
    container_id: Mapped[str | None] = mapped_column(String(512))
    image_name: Mapped[str | None] = mapped_column(String(512))
    software: Mapped[str | None] = mapped_column(String(256))
    jar_path: Mapped[str | None] = mapped_column(String(512))
    asset_id: Mapped[str | None] = mapped_column(String(128))
    asset_ip: Mapped[str | None] = mapped_column(String(64))
    cluster_name: Mapped[str | None] = mapped_column(String(128))
    cluster_id: Mapped[str | None] = mapped_column(String(128))
    namespace: Mapped[str | None] = mapped_column(String(128))
    vuln_address: Mapped[str | None] = mapped_column(String(512))
    fix_urgency: Mapped[str | None] = mapped_column(String(64))
    asset_ip_public: Mapped[str | None] = mapped_column(String(64))
    asset_remark: Mapped[str | None] = mapped_column(String(256))
    group_name: Mapped[str | None] = mapped_column(String(128))
    group_id: Mapped[str | None] = mapped_column(String(128))
    vuln_description: Mapped[str | None] = mapped_column(Text)
    scan_type: Mapped[str | None] = mapped_column(String(32))
    fix_suggestion: Mapped[str | None] = mapped_column(Text)
    scanner_status: Mapped[str | None] = mapped_column(String(64))
    first_seen_at: Mapped[str | None] = mapped_column(String(32))
    last_seen_at: Mapped[str | None] = mapped_column(String(32))


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    username: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class ManagedSystem(Base):
    """用户创建的业务系统，每个系统对应一张独立物理表。"""

    __tablename__ = "managed_systems"
    __table_args__ = (UniqueConstraint("table_name", name="uq_managed_table_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    table_name: Mapped[str] = mapped_column(String(64), nullable=False)
    physical_table: Mapped[str] = mapped_column(String(80), nullable=False)
    columns_json: Mapped[str] = mapped_column(Text, nullable=False)
    filter_order_json: Mapped[str | None] = mapped_column(Text)
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    init_filename: Mapped[str | None] = mapped_column(String(256))
    platform_slug: Mapped[str | None] = mapped_column(String(64), index=True)  # 所属平台适配器
    is_active: Mapped[bool] = mapped_column(default=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class CustomFieldDefinition(Base):
    """用户自定义词条/表头定义。"""

    __tablename__ = "custom_field_definitions"
    __table_args__ = (UniqueConstraint("field_key", name="uq_custom_field_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    field_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    field_type: Mapped[str] = mapped_column(String(16), default="text")  # text | select | number | date
    options: Mapped[str | None] = mapped_column(Text)  # select 选项，逗号或 JSON 数组
    show_in_table: Mapped[bool] = mapped_column(default=True)
    show_in_filter: Mapped[bool] = mapped_column(default=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class ExportTemplate(Base):
    """系统报表导出字段模板（随库迁移）。"""

    __tablename__ = "export_templates"
    __table_args__ = (UniqueConstraint("system_slug", "name", name="uq_export_tpl_system_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    system_slug: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    scope: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    fields_json: Mapped[str] = mapped_column(Text, nullable=False)
    is_default: Mapped[bool] = mapped_column(default=False)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class CustomFieldValue(Base):
    """每条漏洞上的自定义字段值。"""

    __tablename__ = "custom_field_values"
    __table_args__ = (UniqueConstraint("vulnerability_id", "field_id", name="uq_vuln_field"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id"), index=True)
    field_id: Mapped[int] = mapped_column(ForeignKey("custom_field_definitions.id"), index=True)
    value: Mapped[str | None] = mapped_column(Text)

