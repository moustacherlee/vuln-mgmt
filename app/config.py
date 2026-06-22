import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DATA_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL 环境变量未设置，请配置 PostgreSQL 连接串")

SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-use-long-random-string")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRE_HOURS", "24"))

# ── 台账状态 ────────────────────────────────────────────────────
STATUS_OPEN = "Open"        # 初始化导入 / 人工新建记录默认
STATUS_NEW = "新增的"       # 扫描对账：平台新扫出（库无或重开）
STATUS_CLOSED = "Closed"   # 扫描对账：库有、新表无

# ── 人工标记、不参与 A=B 对账 ───────────────────────────────────
STATUS_EXCEPTION = "例外的"

# A=B：B 排除 Closed 与 例外的（及旧「已忽略」兼容）
# 导入比对同样只梳理「仍关注」记录；Closed/例外的 为历史留存
RECONCILE_EXCLUDE_STATUSES = (
    STATUS_CLOSED,
    STATUS_EXCEPTION,
    "已忽略",
)

# 历史 / 归档视图（与对账排除口径一致）
ARCHIVE_STATUSES = RECONCILE_EXCLUDE_STATUSES

# 编辑状态下拉建议项（非固定枚举；库内已有状态会动态合并）
SUGGESTED_STATUSES = (
    STATUS_OPEN,
    STATUS_NEW,
    STATUS_CLOSED,
    STATUS_EXCEPTION,
)

# 仅迁移自动/例外相关旧标签，人工状态保持不变
LEGACY_STATUS_MIGRATION = {
    "新开漏洞": STATUS_NEW,
    "已忽略": STATUS_EXCEPTION,
}

# 判定「同一漏洞」：数据指纹 = SHA256(影响资产ID||作用域||漏洞名称)
FINGERPRINT_FIELD = "fingerprint"
MATCH_KEY_FIELD = "fingerprint"  # 兼容旧名；入库列 _fingerprint / identity_key

SCOPE_ACTIVE = "active"
SCOPE_HISTORY = "history"
SCOPE_ALL = "all"

FILTER_OPTION_LIMIT = 500

# ── 导出配置 ──────────────────────────────────────────────────────
# 单次导出最大行数（可通过环境变量覆盖，0 表示不限制）
EXPORT_MAX_ROWS = int(os.getenv("EXPORT_MAX_ROWS", "0"))
# 流式导出每次从数据库取出的批次大小
EXPORT_CHUNK_SIZE = int(os.getenv("EXPORT_CHUNK_SIZE", "5000"))
# 超过此行数时前端弹出确认提示
EXPORT_WARN_THRESHOLD = int(os.getenv("EXPORT_WARN_THRESHOLD", "10000"))

DEFAULT_ADMIN_USER = os.getenv("DEFAULT_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")

ROLES = ("admin", "editor", "viewer")
