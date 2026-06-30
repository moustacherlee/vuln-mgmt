from pathlib import Path

import os
from io import BytesIO
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.auth import (
    RequireAdmin,
    RequireEditor,
    RequireViewer,
    create_access_token,
    hash_password,
    verify_password,
)
from app.config import DEFAULT_ADMIN_PASSWORD, DEFAULT_ADMIN_USER, EXPORT_MAX_ROWS, SCOPE_ACTIVE, SCOPE_ALL
from app.database import SessionLocal, bootstrap_admin, get_db, init_db
from app.models import ImportBatch, User
from app.parser import parse_excel
from app.schemas import (
    CustomFieldCreate,
    CustomFieldOut,
    CustomFieldUpdate,
    ImportResult,
    LoginRequest,
    ReportImportResult,
    ReconcileOut,
    StatsOut,
    ExportTemplateCreate,
    ExportTemplateOut,
    SystemExportColumnsOut,
    SystemExportRequest,
    SystemInitResult,
    SystemOut,
    SystemColumnCreate,
    SystemColumnOut,
    SystemFilterOrderOut,
    SystemFilterOrderUpdate,
    SystemRecordCreate,
    SystemRecordOut,
    SystemRecordUpdate,
    TokenResponse,
    UserOut,
    VulnOut,
    VulnUpdate,
)
from app.platforms import registry as platform_registry
from app.schemas import PlatformChoice
from app.services import custom_field_service, export_service, export_template_service, report_import_service, system_service, vuln_service
from app.services.audit_service import log_action
from app.services.filter_utils import FILTER_FIELDS
from app.services.import_service import run_import_batch
from app.services.system_import_service import (
    create_system_import_batch,
    run_system_import_batch,
    system_stats,
)
from app.services.reconcile_service import count_ledger_platform_scope, run_reconcile_check
from app.services.status_service import list_status_options

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

# Redis 缓存 TTL（秒）
CACHE_TTL = int(os.getenv("CACHE_TTL", "300"))


def _invalidate_caches(system_slug: str | None = None) -> None:
    """导入/编辑后失效相关缓存。"""
    from app.cache import get_cache
    c = get_cache()
    c.delete_pattern("stats:*")
    c.delete_pattern("filter_options:*")
    if system_slug:
        c.delete_pattern(f"system_stats:{system_slug}:*")
        c.delete_pattern(f"system_filter_options:{system_slug}:*")


def create_app() -> FastAPI:
    app = FastAPI(title="漏洞管理系统", version="2.0.0")

    # ── 中间件 ──
    app.add_middleware(GZipMiddleware, minimum_size=512)  # 压缩 >512B 的响应

    @app.on_event("startup")
    def on_startup():
        init_db()
        bootstrap_admin()
        # 恢复上次异常中断的导入任务
        from app.import_queue import get_import_queue
        recovered = get_import_queue().recover_stuck_jobs()
        if recovered:
            import logging
            logging.getLogger("uvicorn").info(
                f"[import_queue] 已恢复 {recovered} 个卡住的导入任务"
            )

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    def _parse_filters(**kwargs) -> dict[str, str]:
        return {k: v.strip() for k, v in kwargs.items() if v and str(v).strip()}

    def _merge_custom_filters(filters: dict[str, str], request: Request) -> dict[str, str]:
        merged = dict(filters)
        for k, v in request.query_params.items():
            if k.startswith("cf_") and str(v).strip():
                merged[k] = str(v).strip()
        return merged

    @app.get("/")
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.post("/api/auth/login", response_model=TokenResponse)
    def login(body: LoginRequest, db: Session = Depends(get_db)):
        user = db.query(User).filter(User.username == body.username).first()
        if not user or not user.is_active or not verify_password(body.password, user.password_hash):
            raise HTTPException(401, "用户名或密码错误")
        token = create_access_token(user.id, user.username, user.role)
        return TokenResponse(access_token=token, username=user.username, role=user.role)

    @app.get("/api/auth/me", response_model=UserOut)
    def me(user: User = Depends(RequireViewer)):
        return user

    @app.get("/api/status-options")
    def status_options(db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        return {"options": list_status_options(db)}

    @app.get("/api/stats", response_model=StatsOut)
    def stats(db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        from app.cache import get_cache

        cache_key = "stats:overview"
        c = get_cache()
        cached = c.get(cache_key)
        if cached is not None:
            return cached
        result = vuln_service.get_stats(db)
        c.set(cache_key, result, ttl=CACHE_TTL)
        return result

    @app.get("/api/filter-options")
    def filter_options(
        request: Request,
        scope: str = Query(SCOPE_ACTIVE),
        source_vuln_id: str | None = None,
        cve_base: str | None = None,
        cve_number: str | None = None,
        vuln_name: str | None = None,
        container_name: str | None = None,
        software: str | None = None,
        image_name: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        asset_ip: str | None = None,
        cluster_name: str | None = None,
        namespace: str | None = None,
        remark: str | None = None,
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        from app.cache import get_cache

        filters = _merge_custom_filters(
            _parse_filters(
                source_vuln_id=source_vuln_id,
                cve_base=cve_base,
                cve_number=cve_number,
                vuln_name=vuln_name,
                container_name=container_name,
                software=software,
                image_name=image_name,
                status=status,
                assignee=assignee,
                priority=priority,
                asset_ip=asset_ip,
                cluster_name=cluster_name,
                namespace=namespace,
                remark=remark,
            ),
            request,
        )
        has_active_filters = any(
            v for k, v in (filters or {}).items()
            if k.startswith("cf_") or str(v).strip()
        )
        # 无筛选条件时走缓存（最常见场景：页面首次加载）
        c = get_cache()
        if not has_active_filters:
            cache_key = f"filter_options:{scope}"
            cached = c.get(cache_key)
            if cached is not None:
                return cached

        custom_defs = [custom_field_service.definition_to_dict(d) for d in custom_field_service.list_definitions(db)]
        result = {
            "fields": list(FILTER_FIELDS),
            "custom_fields": custom_defs,
            "scope": scope,
            "options": vuln_service.get_filter_options(db, filters, scope),
        }

        if not has_active_filters:
            c.set(f"filter_options:{scope}", result, ttl=CACHE_TTL)
        return result

    @app.get("/api/custom-fields", response_model=list[CustomFieldOut])
    def list_custom_fields(db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        return [custom_field_service.definition_to_dict(d) for d in custom_field_service.list_definitions(db)]

    @app.post("/api/custom-fields", response_model=CustomFieldOut)
    def create_custom_field(
        data: CustomFieldCreate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        try:
            row = custom_field_service.create_definition(
                db,
                label=data.label,
                field_type=data.field_type,
                options=data.options,
                show_in_table=data.show_in_table,
                show_in_filter=data.show_in_filter,
                field_key=data.field_key,
                user=user,
            )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return custom_field_service.definition_to_dict(row)

    @app.patch("/api/custom-fields/{field_id}", response_model=CustomFieldOut)
    def update_custom_field(
        field_id: int,
        data: CustomFieldUpdate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        try:
            row = custom_field_service.update_definition(db, field_id, user, **data.model_dump(exclude_unset=True))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if not row:
            raise HTTPException(404, "字段不存在")
        return custom_field_service.definition_to_dict(row)

    @app.delete("/api/custom-fields/{field_id}")
    def delete_custom_field(
        field_id: int,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        if not custom_field_service.delete_definition(db, field_id, user):
            raise HTTPException(404, "字段不存在")
        return {"ok": True}

    @app.get("/api/vulnerabilities")
    def list_vulns(
        request: Request,
        scope: str = Query(SCOPE_ACTIVE),
        source_vuln_id: str | None = None,
        cve_base: str | None = None,
        cve_number: str | None = None,
        vuln_name: str | None = None,
        container_name: str | None = None,
        software: str | None = None,
        image_name: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        asset_ip: str | None = None,
        cluster_name: str | None = None,
        namespace: str | None = None,
        remark: str | None = None,
        skip: int = Query(0, ge=0),
        limit: int = Query(50, ge=1, le=500),
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        filters = _merge_custom_filters(
            _parse_filters(
                source_vuln_id=source_vuln_id,
                cve_base=cve_base,
                cve_number=cve_number,
                vuln_name=vuln_name,
                container_name=container_name,
                software=software,
                image_name=image_name,
                status=status,
                assignee=assignee,
                priority=priority,
                asset_ip=asset_ip,
                cluster_name=cluster_name,
                namespace=namespace,
                remark=remark,
            ),
            request,
        )
        items, total, cf_map = vuln_service.list_vulnerabilities(db, filters, scope, skip, limit)
        return {
            "total": total,
            "scope": scope,
            "items": [VulnOut.model_validate(vuln_service.vuln_to_out(db, i, cf_map.get(i.id, {}))) for i in items],
            "filters": filters,
        }

    @app.get("/api/vulnerabilities/{vuln_id}", response_model=VulnOut)
    def get_vuln(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        vuln = vuln_service.get_vulnerability(db, vuln_id)
        if not vuln:
            raise HTTPException(404, "漏洞不存在")
        return VulnOut.model_validate(vuln_service.vuln_to_out(db, vuln))

    @app.patch("/api/vulnerabilities/{vuln_id}", response_model=VulnOut)
    def update_vuln(
        vuln_id: int,
        data: VulnUpdate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        try:
            vuln = vuln_service.update_vulnerability(db, vuln_id, data, user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if not vuln:
            raise HTTPException(404, "漏洞不存在")
        return VulnOut.model_validate(vuln_service.vuln_to_out(db, vuln))

    @app.delete("/api/vulnerabilities/{vuln_id}")
    def delete_vuln(
        vuln_id: int,
        db: Session = Depends(get_db),
        user: User = Depends(RequireAdmin),
    ):
        try:
            ok = vuln_service.delete_vulnerability(db, vuln_id, user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if not ok:
            raise HTTPException(404, "漏洞不存在")
        return {"ok": True}

    def _run_import_job(batch_id: str, content: bytes, raw_count: int):
        db = SessionLocal()
        try:
            records = parse_excel(content)
            run_import_batch(db, batch_id, records, raw_count)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _run_system_import_job(system_slug: str, batch_id: str, content: bytes):
        db = SessionLocal()
        try:
            run_system_import_batch(db, system_slug, batch_id, content)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @app.post("/api/systems/{slug}/import", response_model=ImportResult)
    async def import_system_excel(
        slug: str,
        file: UploadFile = File(...),
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        filename_lower = (file.filename or "").lower()
        if not filename_lower.endswith((".xlsx", ".xls", ".csv")):
            raise HTTPException(400, "请上传 .xlsx、.xls 或 .csv 文件")

        content = await file.read()

        # 使用平台适配器解析和计数
        platform = platform_registry.get(system.platform_slug) if system.platform_slug else None
        try:
            if platform is not None:
                records = platform.parse_excel(content)
                raw_count = len(records)
            elif filename_lower.endswith(".csv"):
                # 无平台绑定但上传 CSV：用通用 CSV 解析
                import csv, io as _io
                text = content.decode("utf-8-sig")
                raw_count = sum(1 for _ in csv.DictReader(_io.StringIO(text)))
            else:
                import pandas as pd
                from io import BytesIO

                raw_count = len(pd.read_excel(BytesIO(content)))
                parse_excel(content)
        except Exception as e:
            raise HTTPException(400, f"文件解析失败: {e}") from e

        batch = create_system_import_batch(db, file.filename, slug, user)
        log_action(
            db,
            user,
            "import_start",
            "import_batch",
            batch.id,
            {"filename": file.filename, "system_slug": slug},
        )
        _invalidate_caches(system_slug=slug)

        # 提交到导入队列（异步执行，不阻塞请求）
        from app.import_queue import get_import_queue
        get_import_queue().submit(batch.id, _run_system_import_job, slug, batch.id, content)

        return ImportResult(batch_id=batch.id, status=batch.status, total_in_file=raw_count)

    @app.get("/api/systems/{slug}/stats")
    def get_system_stats(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        return system_stats(db, system)

    @app.get("/api/systems/{slug}/reconcile")
    def get_system_reconcile(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        last = (
            db.query(ImportBatch)
            .filter(ImportBatch.system_slug == slug, ImportBatch.status == "done")
            .order_by(ImportBatch.finished_at.desc())
            .first()
        )
        stats = system_stats(db, system)
        if last:
            return {
                "system_slug": slug,
                "physical_table": system.physical_table,
                "display_name": system.display_name,
                "platform_count_a": last.total_in_file,
                "ledger_count_b": last.still_active,
                "reconcile_ok": last.reconcile_ok,
                "reconcile_diff": last.reconcile_diff,
                "reconcile_message": last.reconcile_message,
                "last_import_at": last.finished_at,
                "last_filename": last.filename,
                "batch_new_added": last.new_added,
                "batch_closed": last.closed,
                "batch_unchanged": last.unchanged,
                "batch_updated": last.updated,
                "batch_reopened": last.reopened,
                "active_total": stats["active_total"],
            }
        b = stats["active_total"]
        return {
            "system_slug": slug,
            "physical_table": system.physical_table,
            "display_name": system.display_name,
            "platform_count_a": None,
            "ledger_count_b": b,
            "reconcile_ok": None,
            "reconcile_diff": None,
            "reconcile_message": f"尚无导入记录。库表 {system.physical_table} 仍关注 B={b}。请先选择本系统并上传 Excel。",
            "last_import_at": None,
            "last_filename": None,
            "batch_new_added": None,
            "batch_closed": None,
            "batch_unchanged": None,
            "batch_updated": None,
            "batch_reopened": None,
            "active_total": b,
        }

    @app.post("/api/import", response_model=ImportResult)
    async def import_excel(
        file: UploadFile = File(...),
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        if not file.filename or not file.filename.lower().endswith((".xlsx", ".xls", ".csv")):
            raise HTTPException(400, "请上传 .xlsx、.xls 或 .csv 文件")

        content = await file.read()
        try:
            import pandas as pd
            from io import BytesIO

            raw_count = len(pd.read_excel(BytesIO(content)))
            parse_excel(content)
        except Exception as e:
            raise HTTPException(400, f"文件解析失败: {e}") from e

        batch = vuln_service.create_import_batch(db, file.filename, user)
        log_action(db, user, "import_start", "import_batch", batch.id, {"filename": file.filename})
        _invalidate_caches()

        from app.import_queue import get_import_queue
        get_import_queue().submit(batch.id, _run_import_job, batch.id, content, raw_count)

        return ImportResult(batch_id=batch.id, status=batch.status, total_in_file=raw_count)

    @app.get("/api/import/queue-status")
    def get_import_queue_status(_: User = Depends(RequireEditor)):
        from app.import_queue import get_import_queue
        return get_import_queue().status()

    @app.get("/api/import/{batch_id}", response_model=ImportResult)
    def get_import_status(
        batch_id: str,
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        batch = vuln_service.get_import_batch(db, batch_id)
        if not batch:
            raise HTTPException(404, "导入任务不存在")
        return ImportResult(
            batch_id=batch.id,
            status=batch.status,
            total_in_file=batch.total_in_file,
            new_added=batch.new_added,
            closed=batch.closed,
            unchanged=batch.unchanged,
            updated=getattr(batch, "updated", 0) or 0,
            reopened=batch.reopened,
            still_active=batch.still_active,
            reconcile_ok=batch.reconcile_ok,
            reconcile_diff=batch.reconcile_diff,
            reconcile_message=batch.reconcile_message,
            error_message=batch.error_message,
        )

    @app.get("/api/reconcile", response_model=ReconcileOut)
    def get_reconcile(
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        last = (
            db.query(ImportBatch)
            .filter(ImportBatch.status == "done")
            .order_by(ImportBatch.finished_at.desc())
            .first()
        )
        platform_a = last.total_in_file if last else None
        if platform_a is not None:
            result = run_reconcile_check(db, platform_a, None)
        else:
            from app.config import RECONCILE_EXCLUDE_STATUSES
            from app.services.reconcile_service import count_by_status, ledger_status_breakdown

            b = count_ledger_platform_scope(db)
            result = {
                "platform_count_a": None,
                "ledger_count_b": b,
                "reconcile_ok": None,
                "reconcile_diff": None,
                "reconcile_message": f"尚无导入记录。库内台账 B={b}（排除 Closed / 例外的）。请先上传平台导出 Excel。",
                "ledger_by_status": ledger_status_breakdown(db),
                "exclude_statuses": list(RECONCILE_EXCLUDE_STATUSES),
            }

        return ReconcileOut(
            platform_count_a=result["platform_count_a"],
            ledger_count_b=result["ledger_count_b"],
            reconcile_ok=result["reconcile_ok"],
            reconcile_diff=result["reconcile_diff"],
            reconcile_message=result["reconcile_message"],
            ledger_by_status=result.get("ledger_by_status", {}),
            exclude_statuses=result.get("exclude_statuses", []),
            last_import_at=last.finished_at if last else None,
        )

    # ── 平台注册表 ─────────────────────────────────────────────

    @app.get("/api/platforms", response_model=list[PlatformChoice])
    def list_platforms():
        """返回所有已注册的扫描平台适配器。"""
        return [PlatformChoice(id=p.platform_id, name=p.platform_name) for p in platform_registry.list_all()]

    # ── 多系统动态表 ─────────────────────────────────────────────

    @app.get("/api/systems", response_model=list[SystemOut])
    def list_systems(db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        return [SystemOut.model_validate(system_service.system_to_dict(s)) for s in system_service.list_systems(db)]

    @app.post("/api/systems/init", response_model=SystemInitResult)
    async def init_system(
        display_name: str = Query(..., min_length=1, max_length=128),
        table_name: str = Query(..., min_length=1, max_length=63),
        platform_slug: str | None = Query(None),
        file: UploadFile = File(...),
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        if not file.filename or not file.filename.lower().endswith((".xlsx", ".xls", ".csv")):
            raise HTTPException(400, "请上传 .xlsx、.xls 或 .csv 文件")
        content = await file.read()

        # 校验平台
        if platform_slug and not platform_registry.get(platform_slug):
            raise HTTPException(400, f"未知平台: {platform_slug}")

        # 验证文件可解析
        try:
            if platform_slug:
                platform = platform_registry.get(platform_slug)
                if platform:
                    platform.parse_excel(content)  # 平台适配器处理 CSV/Excel
                else:
                    from app.services.generic_parser import parse_excel_generic
                    parse_excel_generic(content)
            elif file.filename.lower().endswith(".csv"):
                import csv, io as _io
                text = content.decode("utf-8-sig")
                next(csv.DictReader(_io.StringIO(text)))  # 至少有一行
            else:
                from app.services.generic_parser import parse_excel_generic
                parse_excel_generic(content)
        except Exception as e:
            raise HTTPException(400, f"文件解析失败: {e}") from e
        try:
            system = system_service.init_system_from_file(
                db,
                display_name=display_name,
                table_name=table_name,
                content=content,
                filename=file.filename,
                platform_slug=platform_slug,
                user=user,
            )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return SystemInitResult(
            system=SystemOut.model_validate(system_service.system_to_dict(system)),
            imported_rows=system.row_count,
        )

    @app.get("/api/systems/{slug}", response_model=SystemOut)
    def get_system(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        return SystemOut.model_validate(system_service.system_to_dict(system))

    @app.put("/api/systems/{slug}/filter-order", response_model=SystemFilterOrderOut)
    def save_filter_order(
        slug: str,
        body: SystemFilterOrderUpdate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        try:
            order = system_service.set_filter_order(db, system, mode=body.mode, order=body.order, user=user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return SystemFilterOrderOut.model_validate(order)

    @app.delete("/api/systems/{slug}")
    def remove_system(slug: str, db: Session = Depends(get_db), user: User = Depends(RequireEditor)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        system_service.delete_system(db, system, user)
        return {"ok": True}

    @app.post("/api/systems/{slug}/columns", response_model=SystemColumnOut)
    def add_system_column(
        slug: str,
        body: SystemColumnCreate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        try:
            col = system_service.add_custom_column(
                db, system, label=body.label, sql_type=body.sql_type, user=user
            )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return SystemColumnOut.model_validate(col)

    @app.get("/api/systems/{slug}/export-columns", response_model=SystemExportColumnsOut)
    def list_export_columns(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        cols = export_service.list_exportable_columns(system)
        return SystemExportColumnsOut(columns=[SystemColumnOut.model_validate(c) for c in cols])

    @app.get("/api/systems/{slug}/export-count")
    def get_export_count(
        slug: str,
        request: Request,
        scope: str = Query(SCOPE_ALL),
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        """导出前预览匹配行数（不取数据），供前端展示和超大导出确认。"""
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        filters = {}
        for k, v in request.query_params.items():
            if k.startswith("f_") and str(v).strip():
                filters[k[2:]] = str(v).strip()
        total = export_service.count_matching_rows(db, system, filters=filters, scope=scope)
        return {"total": total, "max_export_rows": EXPORT_MAX_ROWS if EXPORT_MAX_ROWS > 0 else None}

    @app.get("/api/systems/{slug}/export-templates", response_model=list[ExportTemplateOut])
    def list_export_templates(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        return [ExportTemplateOut.model_validate(t) for t in export_template_service.list_templates(db, system)]

    @app.post("/api/systems/{slug}/export-templates", response_model=ExportTemplateOut)
    def save_export_template(
        slug: str,
        body: ExportTemplateCreate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        try:
            if body.overwrite:
                tpl = export_template_service.upsert_template(
                    db,
                    system,
                    name=body.name,
                    fields=body.fields,
                    scope=body.scope,
                    is_default=body.is_default,
                    user=user,
                )
            else:
                tpl = export_template_service.create_template(
                    db,
                    system,
                    name=body.name,
                    fields=body.fields,
                    scope=body.scope,
                    is_default=body.is_default,
                    user=user,
                )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return ExportTemplateOut.model_validate(tpl)

    @app.post("/api/systems/{slug}/export-templates/{template_id}/default", response_model=ExportTemplateOut)
    def set_default_export_template(
        slug: str,
        template_id: str,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        try:
            tpl = export_template_service.set_default_template(db, system, template_id, user=user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return ExportTemplateOut.model_validate(tpl)

    @app.delete("/api/systems/{slug}/export-templates/{template_id}")
    def remove_export_template(
        slug: str,
        template_id: str,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        try:
            export_template_service.delete_template(db, system, template_id, user=user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return {"ok": True}

    @app.post("/api/systems/{slug}/report-import", response_model=ReportImportResult)
    async def import_system_report(
        slug: str,
        file: UploadFile = File(...),
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        """人工编辑后的报表导回：仅按记录ID更新已有行及新增列，不增删行。"""
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        if not file.filename or not file.filename.lower().endswith((".xlsx", ".xls", ".csv")):
            raise HTTPException(400, "请上传 .xlsx、.xls 或 .csv 文件")
        content = await file.read()
        try:
            stats = report_import_service.run_report_import(db, slug, content, user=user)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return ReportImportResult.model_validate(stats)

    @app.post("/api/systems/{slug}/export")
    def export_system_report(
        slug: str,
        body: SystemExportRequest,
        request: Request,
        scope: str = Query(SCOPE_ALL),
        db: Session = Depends(get_db),
        user: User = Depends(RequireViewer),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        filters = {}
        for k, v in request.query_params.items():
            if k.startswith("f_") and str(v).strip():
                filters[k[2:]] = str(v).strip()
        try:
            content, filename, row_count = export_service.export_system_excel(
                db,
                system,
                body.fields,
                filters=filters,
                scope=scope,
                user=user,
            )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        encoded = quote(filename)
        return StreamingResponse(
            BytesIO(content),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{encoded}",
                "X-Export-Rows": str(row_count),
            },
        )

    @app.get("/api/systems/{slug}/records")
    def list_system_records(
        request: Request,
        slug: str,
        scope: str = Query(SCOPE_ALL),
        skip: int = Query(0, ge=0),
        limit: int = Query(50, ge=1, le=500),
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        filters = {}
        for k, v in request.query_params.items():
            if k.startswith("f_") and str(v).strip():
                filters[k[2:]] = str(v).strip()
        items, total = system_service.list_records(db, system, filters=filters, scope=scope, skip=skip, limit=limit)
        return {
            "total": total,
            "items": items,
            "filters": filters,
            "scope": scope,
        }

    @app.get("/api/systems/{slug}/status-options")
    def system_status_options(slug: str, db: Session = Depends(get_db), _: User = Depends(RequireViewer)):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        from app.services.status_service import list_system_status_options

        return {"options": list_system_status_options(db, system)}

    @app.get("/api/systems/{slug}/filter-options")
    def system_filter_options(
        request: Request,
        slug: str,
        column: str = Query(...),
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        filters = {}
        scope = str(request.query_params.get("scope", SCOPE_ALL)).strip() or SCOPE_ALL
        for k, v in request.query_params.items():
            if k.startswith("f_") and str(v).strip():
                filters[k[2:]] = str(v).strip()
        return {
            "column": column,
            "options": system_service.get_filter_options(
                db, system, column, filters=filters, scope=scope
            ),
        }

    @app.get("/api/systems/{slug}/records/{record_id}", response_model=SystemRecordOut)
    def get_system_record(
        slug: str,
        record_id: int,
        db: Session = Depends(get_db),
        _: User = Depends(RequireViewer),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        rec = system_service.get_record(db, system, record_id)
        if not rec:
            raise HTTPException(404, "记录不存在")
        return SystemRecordOut.model_validate(rec)

    @app.post("/api/systems/{slug}/records", response_model=SystemRecordOut)
    def create_system_record(
        slug: str,
        body: SystemRecordCreate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        rec = system_service.create_record(db, system, body.data, user)
        return SystemRecordOut.model_validate(rec)

    @app.patch("/api/systems/{slug}/records/{record_id}", response_model=SystemRecordOut)
    def update_system_record(
        slug: str,
        record_id: int,
        body: SystemRecordUpdate,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        rec = system_service.update_record(db, system, record_id, body.data, user)
        if not rec:
            raise HTTPException(404, "记录不存在")
        return SystemRecordOut.model_validate(rec)

    @app.delete("/api/systems/{slug}/records/{record_id}")
    def delete_system_record(
        slug: str,
        record_id: int,
        db: Session = Depends(get_db),
        user: User = Depends(RequireEditor),
    ):
        system = system_service.get_system_by_slug(db, slug)
        if not system:
            raise HTTPException(404, "系统不存在")
        if not system_service.delete_record(db, system, record_id, user):
            raise HTTPException(404, "记录不存在")
        return {"ok": True}

    # SPA catch-all: serve index.html for client-side routing (must be last route)
    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = STATIC_DIR / full_path
        if file_path.is_file() and full_path != "index.html":
            return FileResponse(file_path)
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
