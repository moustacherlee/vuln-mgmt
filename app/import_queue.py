# -*- coding: utf-8 -*-
"""数据库持久化的后台导入队列。

替代 FastAPI BackgroundTasks，提供：
- 并发控制（默认最多 2 个导入同时执行，其余排队）
- 启动恢复（服务重启后标记卡住的 running 任务为 failed）
- 进度查询（复用现有 GET /api/import/{batch_id}）

工作原理：
1. API 收到导入请求 → 创建 ImportBatch(pending) → 提交到线程池 → 立即返回
2. ThreadPoolExecutor 内部队列自动排队，最多 max_workers 个同时执行
3. 前端轮询 GET /api/import/{batch_id} 获取实时状态
4. 服务重启：on_startup 中 recover_stuck_jobs() 清理残留 running 状态

无外部依赖，纯 Python 线程池 + 数据库状态协调。
"""
from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from app.database import SessionLocal
from app.models import ImportBatch

MAX_CONCURRENT_IMPORTS = int(os.getenv("IMPORT_WORKERS", "2"))


class ImportJobQueue:
    """导入任务队列（模块级单例）。"""

    def __init__(self, max_workers: int = MAX_CONCURRENT_IMPORTS):
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._lock = threading.Lock()
        self._active_count = 0
        self._max_workers = max_workers

    # ── 启动恢复 ──────────────────────────────────────────────

    def recover_stuck_jobs(self) -> int:
        """服务重启后：将上次未正常结束的 running 任务标记为 failed。"""
        db = SessionLocal()
        try:
            stuck = (
                db.query(ImportBatch)
                .filter(ImportBatch.status == "running")
                .all()
            )
            for batch in stuck:
                batch.status = "failed"
                batch.error_message = "服务重启，导入任务中断。请重新上传文件。"
                batch.finished_at = datetime.utcnow()
            if stuck:
                db.commit()
            return len(stuck)
        finally:
            db.close()

    # ── 提交任务 ──────────────────────────────────────────────

    def submit(self, batch_id: str, job_func, *args) -> None:
        """提交导入任务到后台线程池。

        job_func 签名为 func(*args)，内部自行管理 DB session。
        线程池满时自动排队（ThreadPoolExecutor 内置队列）。
        """
        self._executor.submit(self._wrapper, batch_id, job_func, *args)

    def _wrapper(self, batch_id: str, job_func, *args) -> None:
        """包装器：跟踪活跃任务数。异常由 job_func 内部处理。"""
        with self._lock:
            self._active_count += 1
        try:
            job_func(*args)
        except Exception:
            # job_func 内部已将 batch.status = "failed"
            pass
        finally:
            with self._lock:
                self._active_count = max(0, self._active_count - 1)

    # ── 状态查询 ──────────────────────────────────────────────

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active_count

    @property
    def pending_count(self) -> int:
        """数据库中 pending 状态的 batch 数（含队列中等待的）。"""
        db = SessionLocal()
        try:
            return (
                db.query(ImportBatch)
                .filter(ImportBatch.status == "pending")
                .count()
            )
        finally:
            db.close()

    def status(self) -> dict:
        return {
            "active_jobs": self.active_count,
            "max_workers": self._max_workers,
            "pending_in_queue": self.pending_count,
        }

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)


# ── 模块级单例 ──────────────────────────────────────────────────

_queue: ImportJobQueue | None = None


def get_import_queue() -> ImportJobQueue:
    global _queue
    if _queue is None:
        _queue = ImportJobQueue()
    return _queue
