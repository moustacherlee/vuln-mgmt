"""PostgreSQL 数据库连接与初始化。"""
from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import DATABASE_URL

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,           # 连接前 ping 验证有效性
    pool_size=10,                 # 常驻连接数
    max_overflow=20,              # 峰值额外连接数（最大 30）
    pool_recycle=3600,            # 1 小时后回收连接，防止 PG 侧断开
    pool_timeout=30,              # 等待可用连接的超时（秒）
    connect_args={
        "keepalives_idle": 60,    # 60 秒无数据则发送 keepalive
        "keepalives_interval": 10,  # keepalive 重试间隔
        "keepalives_count": 5,    # keepalive 重试次数
    },
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ── PostgreSQL 索引 ──────────────────────────────────────────────

def _create_indexes(conn):
    """热数据部分索引与 trgm 模糊索引。"""
    conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    statements = [
        # ── 热数据排序索引 ──
        """CREATE INDEX IF NOT EXISTS idx_vuln_active_updated
           ON vulnerabilities (updated_at DESC)
           WHERE status NOT IN ('Closed', '例外的', '已忽略')""",
        # ── 联合筛选索引 ──
        """CREATE INDEX IF NOT EXISTS idx_vuln_cve_container
           ON vulnerabilities (cve_base, container_name)""",
        # ── trgm 模糊搜索索引（高频字段）──
        """CREATE INDEX IF NOT EXISTS idx_vuln_software_trgm
           ON vulnerabilities USING gin (software gin_trgm_ops)""",
        """CREATE INDEX IF NOT EXISTS idx_vuln_vuln_name_trgm
           ON vulnerabilities USING gin (vuln_name gin_trgm_ops)""",
        """CREATE INDEX IF NOT EXISTS idx_vuln_asset_ip_trgm
           ON vulnerabilities USING gin (asset_ip gin_trgm_ops)""",
        """CREATE INDEX IF NOT EXISTS idx_vuln_container_name_trgm
           ON vulnerabilities USING gin (container_name gin_trgm_ops)""",
        # ── 导入对账索引 ──
        """CREATE INDEX IF NOT EXISTS idx_staging_batch_key
           ON import_staging (batch_id, business_key)""",
        """CREATE INDEX IF NOT EXISTS idx_vuln_identity_key
           ON vulnerabilities (identity_key)
           WHERE identity_key IS NOT NULL""",
        # ── 自定义字段值查询索引 ──
        """CREATE INDEX IF NOT EXISTS idx_cfv_vuln_field
           ON custom_field_values (vulnerability_id, field_id)""",
        # ── 审计日志查询索引 ──
        """CREATE INDEX IF NOT EXISTS idx_audit_entity
           ON audit_logs (entity_type, entity_id)""",
    ]
    for stmt in statements:
        conn.execute(text(stmt))


# ── Schema 迁移 ─────────────────────────────────────────────────

def _migrate_schema(conn):
    """增量添加新列（幂等）。"""
    conn.execute(text("ALTER TABLE import_batches ADD COLUMN IF NOT EXISTS reconcile_ok BOOLEAN"))
    conn.execute(text("ALTER TABLE import_batches ADD COLUMN IF NOT EXISTS reconcile_diff INTEGER"))
    conn.execute(text("ALTER TABLE import_batches ADD COLUMN IF NOT EXISTS reconcile_message TEXT"))
    conn.execute(text("ALTER TABLE import_batches ADD COLUMN IF NOT EXISTS system_slug VARCHAR(64)"))
    conn.execute(text("ALTER TABLE import_batches ADD COLUMN IF NOT EXISTS updated INTEGER DEFAULT 0"))
    conn.execute(text("ALTER TABLE managed_systems ADD COLUMN IF NOT EXISTS filter_order_json TEXT"))
    conn.execute(text("ALTER TABLE managed_systems ADD COLUMN IF NOT EXISTS platform_slug VARCHAR(64)"))
    conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS identity_key VARCHAR(64)"))
    conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS workload_id VARCHAR(512)"))

    for col, typ in (
        ("cluster_id", "VARCHAR(128)"),
        ("vuln_address", "VARCHAR(512)"),
        ("fix_urgency", "VARCHAR(64)"),
        ("asset_ip_public", "VARCHAR(64)"),
        ("asset_remark", "VARCHAR(256)"),
        ("group_name", "VARCHAR(128)"),
        ("group_id", "VARCHAR(128)"),
    ):
        conn.execute(text(f"ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS {col} {typ}"))
        conn.execute(text(f"ALTER TABLE import_staging ADD COLUMN IF NOT EXISTS {col} {typ}"))

    _widen_vuln_string_columns(conn)


def _widen_vuln_string_columns(conn) -> None:
    """扩展字段长度，兼容多 CVE 拼接等长文本。"""
    statements = [
        "ALTER TABLE vulnerabilities ALTER COLUMN cve_number TYPE TEXT",
        "ALTER TABLE vulnerabilities ALTER COLUMN cve_base TYPE VARCHAR(128)",
        "ALTER TABLE vulnerabilities ALTER COLUMN container_name TYPE VARCHAR(512)",
        "ALTER TABLE vulnerabilities ALTER COLUMN container_id TYPE VARCHAR(512)",
        "ALTER TABLE vulnerabilities ALTER COLUMN workload_id TYPE VARCHAR(512)",
        "ALTER TABLE import_staging ALTER COLUMN cve_number TYPE TEXT",
        "ALTER TABLE import_staging ALTER COLUMN cve_base TYPE VARCHAR(128)",
        "ALTER TABLE import_staging ALTER COLUMN container_name TYPE VARCHAR(512)",
        "ALTER TABLE import_staging ALTER COLUMN container_id TYPE VARCHAR(512)",
    ]
    for stmt in statements:
        try:
            conn.execute(text(stmt))
        except Exception:
            pass  # 已是目标类型时忽略


# ── 身份指纹回填 ─────────────────────────────────────────────────

def _backfill_identity_keys() -> None:
    from app.business_key import compute_fingerprint_from_vuln
    from app.models import Vulnerability

    db = SessionLocal()
    try:
        updated = 0
        for v in db.query(Vulnerability).yield_per(200):
            fp = compute_fingerprint_from_vuln(v)
            if v.identity_key != fp:
                v.identity_key = fp
                updated += 1
            if updated and updated % 200 == 0:
                db.commit()
        db.commit()
    finally:
        db.close()


def _migrate_status_labels(conn):
    from app.config import LEGACY_STATUS_MIGRATION

    for old, new in LEGACY_STATUS_MIGRATION.items():
        conn.execute(
            text("UPDATE vulnerabilities SET status = :new WHERE status = :old"),
            {"old": old, "new": new},
        )


# ── 初始化入口 ──────────────────────────────────────────────────

def init_db():
    from app import models  # noqa: F401

    wait_for_db()
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        _migrate_schema(conn)
        _migrate_status_labels(conn)
        _create_indexes(conn)
    _backfill_identity_keys()


def wait_for_db(max_retries: int = 30, interval: float = 1.0) -> None:
    """等待数据库接受连接（Docker 启动时 PostgreSQL 可能尚未就绪）。"""
    import time

    for attempt in range(1, max_retries + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception:
            if attempt == max_retries:
                raise RuntimeError("数据库连接失败，请检查 DATABASE_URL 与 PostgreSQL 是否已启动") from None
            time.sleep(interval)


def bootstrap_admin():
    from app.auth import hash_password
    from app.config import DEFAULT_ADMIN_PASSWORD, DEFAULT_ADMIN_USER
    from app.models import User

    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            db.add(User(
                username=DEFAULT_ADMIN_USER,
                password_hash=hash_password(DEFAULT_ADMIN_PASSWORD),
                role="admin",
            ))
            db.commit()
            print(f"[bootstrap] 已创建默认管理员: {DEFAULT_ADMIN_USER}")
    finally:
        db.close()
