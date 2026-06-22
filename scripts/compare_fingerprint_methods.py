#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""并排对比：Test 推荐指纹 vs 18 列业务匹配 vs CVE 漏洞指纹。"""
from __future__ import annotations

import hashlib
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
TEST_LIB = Path(r"D:\Cursor WorkSpace\Test")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(TEST_LIB))

from app.business_key import compute_match_key_from_record
from app.identity import compute_identity_key, identity_key_hash
from app.parser import parse_excel
from vuln_compare_key import build_fingerprint, compare_snapshots

ORIG = ROOT / "data" / "compare_orig.xlsx"
TEST = ROOT / "data" / "compare_test.xlsx"


def multiset_diff(base_counts: Counter, curr_counts: Counter) -> dict:
    unchanged = new = gone = 0
    for k in set(base_counts) | set(curr_counts):
        common = min(base_counts.get(k, 0), curr_counts.get(k, 0))
        unchanged += common
        gone += max(0, base_counts.get(k, 0) - common)
        new += max(0, curr_counts.get(k, 0) - common)
    return {
        "unchanged": unchanged,
        "new": new,
        "gone": gone,
        "base_unique": len(base_counts),
        "curr_unique": len(curr_counts),
    }


def load_test_fingerprints(path: Path) -> list[str]:
    df = pd.read_excel(path)
    df.columns = df.columns.str.strip()
    fps = []
    for _, r in df.iterrows():
        asset = r.get("影响资产ID") or r.get("影响资产ID ")
        fps.append(build_fingerprint(asset, r.get("容器名称"), r.get("漏洞名称")))
    return fps


def main() -> None:
    if not ORIG.exists() or not TEST.exists():
        print(f"缺少测试文件: {ORIG} / {TEST}")
        sys.exit(1)

    orig_records = parse_excel(ORIG.read_bytes())
    test_records = parse_excel(TEST.read_bytes())

    # 1) Test 推荐：影响资产ID || 作用域 || 漏洞名称
    orig_df = pd.read_excel(ORIG)
    test_df = pd.read_excel(TEST)
    test_result = compare_snapshots(orig_df, test_df, use_multiset=True)

    # 2) 18 列业务匹配
    mk_orig = [compute_match_key_from_record(r) for r in orig_records]
    mk_test = [compute_match_key_from_record(r) for r in test_records]
    mk_stats = multiset_diff(Counter(mk_orig), Counter(mk_test))

    # 3) CVE 指纹（旧逻辑）
    ik_orig = [identity_key_hash(compute_identity_key(r)) for r in orig_records]
    ik_test = [identity_key_hash(compute_identity_key(r)) for r in test_records]
    ik_stats = multiset_diff(Counter(ik_orig), Counter(ik_test))

    # Test 推荐（从 parser 记录复算，校验与 pandas 一致）
    rec_fps_orig = load_test_fingerprints(ORIG)
    rec_fps_test = load_test_fingerprints(TEST)
    rec_stats = multiset_diff(Counter(rec_fps_orig), Counter(rec_fps_test))

    print("=" * 72)
    print(f"原始: {ORIG.name}  行数 {len(orig_records)}")
    print(f"测试: {TEST.name}  行数 {len(test_records)}")
    print("=" * 72)
    print()
    print(f"{'方案':<28} {'原始唯一键':>8} {'测试唯一键':>8} {'不变':>6} {'消失':>6} {'新增':>6}")
    print("-" * 72)
    rows = [
        (
            "Test推荐(资产ID+作用域+漏洞名)",
            test_result["baseline_unique_fingerprints"],
            test_result["current_unique_fingerprints"],
            test_result["unchanged"],
            test_result["gone"],
            test_result["new"],
        ),
        (
            "18列业务全量匹配(当前核心)",
            mk_stats["base_unique"],
            mk_stats["curr_unique"],
            mk_stats["unchanged"],
            mk_stats["gone"],
            mk_stats["new"],
        ),
        (
            "CVE+工作负载+软件指纹(旧)",
            ik_stats["base_unique"],
            ik_stats["curr_unique"],
            ik_stats["unchanged"],
            ik_stats["gone"],
            ik_stats["new"],
        ),
    ]
    for name, bu, cu, u, g, n in rows:
        print(f"{name:<28} {bu:>8} {cu:>8} {u:>6} {g:>6} {n:>6}")

    # 两两 disagreements
    print()
    print("=" * 72)
    print("Test推荐 vs 18列：按行对齐（原始侧）")
    print("=" * 72)
    agree_tt_mk = disagree = 0
    disagree_examples = []
    for i, (r, fp, mk) in enumerate(zip(orig_records, rec_fps_orig, mk_orig)):
        # 在测试集中是否存在相同 fp / mk
        fp_in_test = fp in rec_fps_test
        mk_in_test = mk in mk_test
        if fp_in_test == mk_in_test:
            agree_tt_mk += 1
        else:
            disagree += 1
            if len(disagree_examples) < 8:
                disagree_examples.append(
                    {
                        "row": i + 2,
                        "vuln_name": (r.get("vuln_name") or "")[:50],
                        "asset_id": r.get("asset_id"),
                        "container": r.get("container_name"),
                        "test_fp_in_test": fp_in_test,
                        "mk_in_test": mk_in_test,
                    }
                )
    print(f"原始 {len(orig_records)} 行中，Test推荐与18列「是否在测试中出现」一致: {agree_tt_mk}")
    print(f"判定不一致: {disagree}")
    for ex in disagree_examples:
        print(
            f"  行{ex['row']}: {ex['vuln_name']} | 资产={ex['asset_id']} | 容器={ex['container']}"
            f" | Test推荐在测试={ex['test_fp_in_test']} | 18列在测试={ex['mk_in_test']}"
        )

    # 集合级：哪些指纹只在一种方案下算消失
    base_test_fps = set(Counter(rec_fps_orig))
    base_mk = set(Counter(mk_orig))
    curr_test_fps = set(Counter(rec_fps_test))
    curr_mk = set(Counter(mk_test))

    gone_test_only = base_test_fps - curr_test_fps
    gone_mk_only = base_mk - curr_mk
    gone_both = gone_test_only & gone_mk_only
    gone_test_not_mk = gone_test_only - gone_mk_only
    gone_mk_not_test = gone_mk_only - gone_test_only

    print()
    print("消失集合差异（唯一键，非 multiset 行数）:")
    print(f"  仅 Test推荐 判消失: {len(gone_test_only)}")
    print(f"  仅 18列 判消失: {len(gone_mk_only)}")
    print(f"  两者都判消失: {len(gone_both)}")
    print(f"  Test消失但18列仍在: {len(gone_test_not_mk)}")
    print(f"  18列消失但Test仍在: {len(gone_mk_not_test)}")

    if gone_test_not_mk:
        print("\n  Test消失、18列仍保留的键（前5个）:")
        for fp in list(gone_test_not_mk)[:5]:
            idx = rec_fps_orig.index(fp)
            print(f"    - {orig_records[idx].get('vuln_name')[:60]} asset={orig_records[idx].get('asset_id')}")

    if gone_mk_not_test:
        print("\n  18列消失、Test仍保留的键（前5个）:")
        for mk in list(gone_mk_not_test)[:5]:
            idx = mk_orig.index(mk)
            print(f"    - {orig_records[idx].get('vuln_name')[:60]} asset={orig_records[idx].get('asset_id')}")


if __name__ == "__main__":
    main()
