from datetime import datetime

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class VulnBase(BaseModel):
    vuln_name: str | None = None
    cve_number: str | None = None
    cve_base: str | None = None
    container_name: str | None = None
    container_id: str | None = None
    image_name: str | None = None
    software: str | None = None
    jar_path: str | None = None
    asset_id: str | None = None
    asset_ip: str | None = None
    cluster_name: str | None = None
    namespace: str | None = None
    vuln_description: str | None = None
    scan_type: str | None = None
    fix_suggestion: str | None = None
    scanner_status: str | None = None
    status: str | None = None
    remark: str | None = None
    assignee: str | None = None
    priority: str | None = None
    first_seen_at: str | None = None
    last_seen_at: str | None = None


class VulnCreate(VulnBase):
    source_vuln_id: str | None = None
    cve_base: str = Field(..., min_length=1)
    container_name: str = Field(..., min_length=1)
    software: str = Field(..., min_length=1)


class VulnUpdate(BaseModel):
    status: str | None = None
    remark: str | None = None
    assignee: str | None = None
    priority: str | None = None
    custom_fields: dict[str, str] | None = None


class CustomFieldCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=128)
    field_type: str = "text"
    options: list[str] | None = None
    show_in_table: bool = True
    show_in_filter: bool = True
    field_key: str | None = None


class CustomFieldUpdate(BaseModel):
    label: str | None = None
    field_type: str | None = None
    options: list[str] | None = None
    show_in_table: bool | None = None
    show_in_filter: bool | None = None
    sort_order: int | None = None


class CustomFieldOut(BaseModel):
    id: int
    field_key: str
    label: str
    field_type: str
    options: list[str]
    show_in_table: bool
    show_in_filter: bool
    sort_order: int


class VulnOut(VulnBase):
    id: int
    business_key: str
    source_vuln_id: str | None = None
    closed_at: str | None = None
    created_at: datetime
    updated_at: datetime
    custom_fields: dict[str, str] = {}

    model_config = {"from_attributes": True}


class ImportResult(BaseModel):
    batch_id: str
    status: str
    total_in_file: int = 0
    new_added: int = 0
    closed: int = 0
    unchanged: int = 0
    updated: int = 0
    reopened: int = 0
    still_active: int = 0
    reconcile_ok: bool | None = None
    reconcile_diff: int | None = None
    reconcile_message: str | None = None
    error_message: str | None = None


class ReconcileOut(BaseModel):
    platform_count_a: int | None = None
    ledger_count_b: int
    reconcile_ok: bool | None = None
    reconcile_diff: int | None = None
    reconcile_message: str
    ledger_by_status: dict[str, int] = {}
    exclude_statuses: list[str] = []
    last_import_at: datetime | None = None


class StatsOut(BaseModel):
    total: int
    active_total: int
    new_count: int
    open_count: int
    history_total: int
    by_status: dict[str, int]


class SystemColumnOut(BaseModel):
    key: str
    label: str
    sql_type: str | None = None
    meta: bool = False
    readonly: bool = False
    user_added: bool = False


class SystemFilterOrderOut(BaseModel):
    system: list[str] = []
    scanner: list[str] = []


class SystemOut(BaseModel):
    id: int
    slug: str
    display_name: str
    table_name: str
    physical_table: str
    columns: list[SystemColumnOut]
    meta_columns: list[SystemColumnOut] = []
    all_columns: list[SystemColumnOut] = []
    filter_order: SystemFilterOrderOut = SystemFilterOrderOut()
    row_count: int
    init_filename: str | None = None
    platform_slug: str | None = None
    platform_name: str | None = None
    created_at: datetime


class PlatformChoice(BaseModel):
    id: str
    name: str


class SystemFilterOrderUpdate(BaseModel):
    mode: str = Field(..., pattern="^(system|scanner)$")
    order: list[str] = Field(default_factory=list)


class SystemColumnCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=128)
    sql_type: str = "TEXT"


class SystemRecordOut(BaseModel):
    id: int
    data: dict[str, str | None]
    created_at: datetime | None = None
    updated_at: datetime | None = None


class SystemRecordCreate(BaseModel):
    data: dict[str, str] = {}


class SystemRecordUpdate(BaseModel):
    data: dict[str, str] = {}


class SystemExportRequest(BaseModel):
    fields: list[str] = Field(..., min_length=1)


class ExportTemplateOut(BaseModel):
    id: str
    system_slug: str
    name: str
    scope: str
    fields: list[str]
    is_default: bool = False
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ExportTemplateCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    fields: list[str] = Field(..., min_length=1)
    scope: str = "active"
    is_default: bool = False
    overwrite: bool = False


class SystemExportColumnsOut(BaseModel):
    columns: list[SystemColumnOut]


class ReportImportResult(BaseModel):
    total_in_file: int
    updated: int
    inserted: int
    deleted: int
    columns_added: list[str] = []
    skipped_rows: int = 0
    row_count: int = 0
    unknown_ids: int = 0
    missing_ids: int = 0
    message: str = ""


class SystemInitResult(BaseModel):
    system: SystemOut
    imported_rows: int
