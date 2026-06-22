# -*- coding: utf-8 -*-
"""分析 City Tracking 两次比对差异：系统指纹 vs 导出结果表。"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.business_key import build_compare_key, compute_fingerprint_from_record
from app.parser import parse_excel

DIR = Path(r"C:\Users\PC\Desktop\漏洞管理测试\City Tracking")


def load_fps(path: Path) -> tuple[list[dict], dict[str, dict]]:
    recs = parse_excel(path.read_bytes())
    by_fp: dict[str, dict] = {}
    for r in recs:
        fp = compute_fingerprint_from_record(r)
        by_fp[fp] = r
    return recs, by_fp


def brief(r: dict) -> str:
    ck = build_compare_key(r.get("asset_id"), r.get("container_name"), r.get("vuln_name"))
    return ck


def find_result_xlsx() -> Path:
    for p in DIR.iterdir():
        if p.suffix.lower() == ".xlsx" and "CityTracking" in p.name:
            return p
    raise FileNotFoundError("未找到漏洞比对结果_CityTracking.xlsx")


def load_sheet_keys(path: Path, sheet: str) -> set[str]:
    df = pd.read_excel(path, sheet_name=sheet)
    # 尝试常见列名
    for col in ("比对键", "compare_key", "标准比对键", "业务键"):
        if col in df.columns:
            return {str(x).strip() for x in df[col].dropna()}
    # 拼接三列
    parts = []
    for a, b, c in [
        ("影响资产ID", "作用域", "漏洞名称"),
        ("影响资产ID", "容器名称", "漏洞名称"),
        ("asset_id", "scope", "vuln_name"),
    ]:
        if all(x in df.columns for x in (a, b, c)):
            for _, row in df.iterrows():
                scope = row[b]
                if pd.isna(scope) or str(scope).strip() == "":
                    scope = "__HOST__"
                parts.append(f"{str(row[a]).strip()}||{str(scope).strip()}||{str(row[c]).strip()}")
            return set(parts)
    raise ValueError(f"sheet {sheet} 列: {list(df.columns)}")


def main() -> None:
    old_p = DIR / "5.25.xlsx"
    new_p = DIR / "6.1.xlsx"
    result_p = find_result_xlsx()

    old_recs, old_map = load_fps(old_p)
    new_recs, new_map = load_fps(new_p)

    old_fps = set(old_map)
    new_fps = set(new_map)
    sys_unchanged = old_fps & new_fps
    sys_closed = old_fps - new_fps
    sys_new = new_fps - old_fps

    print("=== 系统 parse_excel + 三字段指纹 ===")
    print(f"5.25: {len(old_recs)} 行, 6.1: {len(new_recs)} 行")
    print(f"不变 {len(sys_unchanged)}, 关闭 {len(sys_closed)}, 新增 {len(sys_new)}")

    print("\n=== Excel 列差异 ===")
    df_old = pd.read_excel(old_p, nrows=0)
    df_new = pd.read_excel(new_p, nrows=0)
    cols_old = set(str(c).strip() for c in df_old.columns)
    cols_new = set(str(c).strip() for c in df_new.columns)
    print(f"5.25 独有列: {sorted(cols_old - cols_new)}")
    print(f"6.1 独有列: {sorted(cols_new - cols_old)}")
    print(f"6.1 缺少容器名称: {'容器名称' not in cols_new}")

    # 6.1 无容器名列时，从漏洞说明推断容器（简易）
    df6 = pd.read_excel(new_p)
    has_container_col = "容器名称" in df6.columns

    print("\n=== 6.1 作用域统计（系统解析）===")
    host_cnt = sum(1 for r in new_recs if not (r.get("container_name") or "").strip())
    print(f"container_name 为空 → __HOST__: {host_cnt}/{len(new_recs)}")

    print("\n=== 读取导出结果表 ===")
    xl = pd.ExcelFile(result_p)
    print(f"文件: {result_p.name}, sheets: {xl.sheet_names}")

    sheet_map = {}
    for name in xl.sheet_names:
        low = name.lower()
        if "关闭" in name or "消失" in name:
            sheet_map["closed"] = name
        elif "新增" in name:
            sheet_map["new"] = name
        elif "不变" in name:
            sheet_map["unchanged"] = name
        elif "汇总" in name:
            sheet_map["summary"] = name

    exp_closed_keys: set[str] = set()
    exp_new_keys: set[str] = set()
    exp_unchanged_keys: set[str] = set()

    if "closed" in sheet_map:
        df = pd.read_excel(result_p, sheet_name=sheet_map["closed"])
        print(f"关闭 sheet 列: {list(df.columns)}")
        if "比对键" in df.columns:
            exp_closed_keys = {str(x).strip() for x in df["比对键"].dropna()}
    if "new" in sheet_map:
        df = pd.read_excel(result_p, sheet_name=sheet_map["new"])
        print(f"新增 sheet 列: {list(df.columns)}")
        if "比对键" in df.columns:
            exp_new_keys = {str(x).strip() for x in df["比对键"].dropna()}
    if "unchanged" in sheet_map:
        df = pd.read_excel(result_p, sheet_name=sheet_map["unchanged"])
        print(f"不变 sheet 列: {list(df.columns)}")
        if "比对键" in df.columns:
            exp_unchanged_keys = {str(x).strip() for x in df["比对键"].dropna()}

    print(f"\n导出表: 不变 {len(exp_unchanged_keys)}, 关闭 {len(exp_closed_keys)}, 新增 {len(exp_new_keys)}")

    sys_ck_old = {brief(old_map[fp]): fp for fp in old_fps}
    sys_ck_new = {brief(new_map[fp]): fp for fp in new_fps}
    sys_closed_ck = {brief(old_map[fp]) for fp in sys_closed}
    sys_new_ck = {brief(new_map[fp]) for fp in sys_new}
    sys_unchanged_ck = {brief(old_map[fp]) for fp in sys_unchanged}

    # 导出「不变」但系统判关闭+新增（公告名变更）
    exp_un_but_sys_split = []
    for ck in exp_unchanged_keys:
        in_old = ck in sys_ck_old
        in_new = ck in sys_ck_new
        if not (in_old and in_new):
            exp_un_but_sys_split.append(ck)

    # 系统关闭但导出不变
    sys_closed_not_exp = sys_closed_ck - exp_closed_keys
    exp_closed_not_sys = exp_closed_keys - sys_closed_ck

    print(f"\n=== 差异核心（比对键层面）===")
    print(f"导出「不变」但系统无法两边同时命中: {len(exp_un_but_sys_split)}")
    for ck in sorted(exp_un_but_sys_split)[:10]:
        print(f"  [导出不变/系统分裂] {ck}")

    print(f"\n系统判关闭、导出表未列入关闭: {len(sys_closed_not_exp)}")
    for ck in sorted(sys_closed_not_exp):
        print(f"  [系统关闭] {ck}")

    print(f"\n导出表关闭、系统未判关闭: {len(exp_closed_not_sys)}")
    for ck in sorted(exp_closed_not_sys):
        print(f"  [导出关闭] {ck}")

    # 典型：同资产+scope，漏洞名 SA 编号不同
    print("\n=== 疑似「公告编号更新」配对（同资产+scope，漏洞名不同）===")
    pairs = 0
    for ck_old in sorted(sys_closed_ck):
        parts = ck_old.split("||")
        if len(parts) != 3:
            continue
        a, s, name_old = parts
        for ck_new in sys_new_ck:
            p2 = ck_new.split("||")
            if len(p2) != 3:
                continue
            if p2[0] == a and p2[1] == s and p2[2] != name_old:
                if "SA-" in name_old or "SA-" in p2[2] or "ALINUX" in name_old.upper():
                    pairs += 1
                    print(f"  关: {name_old[:70]}")
                    print(f"  增: {p2[2][:70]}")
                    print()
                    break
    print(f"配对约 {pairs} 组")


if __name__ == "__main__":
    main()
