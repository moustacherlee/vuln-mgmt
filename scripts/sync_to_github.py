#!/usr/bin/env python3
"""将项目必要文件同步到 github/ 目录，供 Git 版本管理。"""
from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "github"
GIT_TMP = ROOT / ".github_git_tmp"

INCLUDE_DIRS = ("app", "static", "scripts")
INCLUDE_FILES = (
    "docker-compose.yml",
    "Dockerfile",
    "requirements.txt",
    "run.py",
    ".env.example",
    ".dockerignore",
    "docker-start.bat",
    "start-system.bat",
)


def _ensure_git() -> None:
    """确保 github/.git 存在（从临时目录或 .git.bak 恢复）。"""
    dest_git = DEST / ".git"
    if dest_git.exists():
        return
    for src in (GIT_TMP / ".git", GIT_TMP / ".git.bak", DEST / ".git.bak"):
        if src.exists():
            shutil.copytree(src, dest_git, dirs_exist_ok=True)
            return


def sync() -> None:
    DEST.mkdir(parents=True, exist_ok=True)
    _ensure_git()

    for d in INCLUDE_DIRS:
        src = ROOT / d
        if not src.exists():
            continue
        dest_dir = DEST / d
        if dest_dir.exists():
            shutil.rmtree(dest_dir, ignore_errors=True)
        shutil.copytree(
            src,
            dest_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )

    for f in INCLUDE_FILES:
        src = ROOT / f
        if src.exists():
            shutil.copy2(src, DEST / f)

    samples = DEST / "data" / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    sample_xlsx = ROOT / "app_all.xlsx"
    if sample_xlsx.exists():
        shutil.copy2(sample_xlsx, samples / "app_all.xlsx")

    (DEST / "data" / ".gitkeep").write_text("", encoding="utf-8")

    # 保留已有 README / .gitignore（若同步前已存在）
    if not (DEST / "README.md").exists():
        readme_src = ROOT / "README.md"
        if readme_src.exists():
            shutil.copy2(readme_src, DEST / "README.md")

    if not (DEST / ".gitignore").exists():
        gi = ROOT / ".gitignore"
        if gi.exists():
            shutil.copy2(gi, DEST / ".gitignore")

    print(f"Synced to {DEST}")


if __name__ == "__main__":
    sync()
