#!/usr/bin/env python3
"""清空业务数据（保留 users 管理员账号）。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import text

from app.database import engine, init_db
from app.services.system_service import _quote_ident


def purge_business_data() -> None:
    init_db()
    with engine.begin() as conn:
        rows = conn.execute(
            text("SELECT physical_table FROM managed_systems WHERE physical_table IS NOT NULL")
        ).scalars().all()
        for ptable in rows:
            conn.execute(text(f"DROP TABLE IF EXISTS {_quote_ident(ptable)} CASCADE"))

        try:
            orphans = conn.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename LIKE 'sys_%'"
                )
            ).scalars().all()
            for name in orphans:
                conn.execute(text(f"DROP TABLE IF EXISTS {_quote_ident(name)} CASCADE"))
        except Exception:
            pass

        conn.execute(text("TRUNCATE TABLE custom_field_values RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE custom_field_definitions RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE import_staging RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE import_batches RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE vulnerabilities RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE audit_logs RESTART IDENTITY CASCADE"))
        conn.execute(text("TRUNCATE TABLE managed_systems RESTART IDENTITY CASCADE"))

    print("已清空：managed_systems、vulnerabilities、import_batches、自定义字段、审计日志及全部 sys_* 表")
    print("保留：users（管理员账号未动）")


if __name__ == "__main__":
    purge_business_data()
