#!/usr/bin/env python3
"""从本地 Excel 执行一次导入（用于初始化或排查）。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.database import SessionLocal, init_db
from app.models import ImportBatch
from app.parser import parse_excel
from app.services.import_service import run_import_batch


def find_desktop_raw() -> Path:
    desktop = Path.home() / "Desktop"
    for f in desktop.glob("*.xlsx"):
        if f.stat().st_size == 23835:
            return f
    for name in ("原始数据.xlsx",):
        p = desktop / name
        if p.exists():
            return p
    raise FileNotFoundError("桌面上未找到 原始数据.xlsx")


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else find_desktop_raw()
    print(f"导入文件: {path}")
    init_db()
    content = path.read_bytes()
    records = parse_excel(content)
    print(f"解析行数: {len(records)}")

    db = SessionLocal()
    try:
        db.query(ImportBatch).filter(ImportBatch.status == "running").update(
            {"status": "failed", "error_message": "被管理员脚本终止"}
        )
        db.commit()

        batch = ImportBatch(filename=path.name)
        db.add(batch)
        db.commit()
        db.refresh(batch)

        result = run_import_batch(db, batch.id, records, len(records))
        print(f"状态: {result.status}")
        print(f"新增: {result.new_added}, 关闭: {result.closed}, 不变: {result.unchanged}")
        print(f"关后又出现新记录: {result.reopened}")
        print(f"A={result.total_in_file}, B={result.still_active}, 对账={result.reconcile_ok}")
        if result.reconcile_message:
            print(result.reconcile_message)
        if result.error_message:
            print(f"错误: {result.error_message}")
            sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    main()
