#!/usr/bin/env python3
"""全表头整行匹配：两份 Excel 所有列完全一致才视为同一条。"""
from __future__ import annotations

import json
import sys
from collections import Counter
from io import BytesIO
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def norm_cell(v) -> str:
    if pd.isna(v):
        return ""
    if isinstance(v, pd.Timestamp):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    return str(v).strip()


def row_tuple(row: pd.Series, cols: list[str]) -> tuple[str, ...]:
    return tuple(norm_cell(row[c]) for c in cols)


def row_summary(row: pd.Series, cols: list) -> dict:
    d = {str(c): norm_cell(row[c]) for c in cols}
    return {
        "漏洞ID": d.get("漏洞ID", ""),
        "漏洞名称": (d.get("漏洞名称", "") or "")[:50],
        "CVE编号": (d.get("CVE编号", "") or "")[:40],
        "容器名称": d.get("容器名称", ""),
        "容器ID": (d.get("容器ID", "") or "")[:16],
        "影响资产IP（私网）": d.get("影响资产IP（私网）", ""),
        "镜像名称": (d.get("镜像名称", "") or "")[:40],
        "最近一次发现时间": d.get("最近一次发现时间", ""),
    }


def load_rows(path: Path) -> tuple[list[str], list[tuple[str, ...]], list[dict]]:
    df = pd.read_excel(BytesIO(path.read_bytes()))
    cols = list(df.columns)  # 保留原始表头（含空格）
    tuples: list[tuple[str, ...]] = []
    summaries: list[dict] = []
    for _, row in df.iterrows():
        tuples.append(row_tuple(row, cols))
        summaries.append(row_summary(row, cols))
    return [str(c) for c in cols], tuples, summaries


def main() -> None:
    orig_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "compare_orig.xlsx"
    test_path = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "data" / "compare_test.xlsx"

    cols_o, orig_rows, orig_sum = load_rows(orig_path)
    cols_t, test_rows, test_sum = load_rows(test_path)

    if cols_o != cols_t:
        print("警告：两份文件表头不完全一致")
        print("原始:", cols_o)
        print("测试:", cols_t)

    orig_ctr = Counter(orig_rows)
    test_ctr = Counter(test_rows)

    unchanged_keys = orig_ctr.keys() & test_ctr.keys()
    disappeared_keys = orig_ctr.keys() - test_ctr.keys()
    appeared_keys = test_ctr.keys() - orig_ctr.keys()

    unchanged_count = sum(min(orig_ctr[k], test_ctr[k]) for k in unchanged_keys)
    disappeared_count = sum(orig_ctr[k] for k in disappeared_keys)
    appeared_count = sum(test_ctr[k] for k in appeared_keys)

    print("=" * 64)
    print("比对方式：32 列表头全部字段整行完全一致（含漏洞ID）")
    print(f"原始数据: {orig_path.name}  {sum(orig_ctr.values())} 行")
    print(f"测试数据: {test_path.name}  {sum(test_ctr.values())} 行")
    print("=" * 64)
    print(f"保持不变: {unchanged_count} 行")
    print(f"测试中没有(消失): {disappeared_count} 行")
    print(f"测试中新出现: {appeared_count} 行")
    print(f"校验: {sum(orig_ctr.values())} = {unchanged_count} + {disappeared_count}")
    print(f"校验: {sum(test_ctr.values())} = {unchanged_count} + {appeared_count}")
    print()

    def first_index(key: tuple[str, ...], rows: list[tuple[str, ...]]) -> int:
        try:
            return rows.index(key)
        except ValueError:
            return -1

    def print_keys(title: str, keys, ctr: Counter, rows, sums, limit=30):
        print(f"\n--- {title} ({sum(ctr[k] for k in keys)} 行, {len(keys)} 种整行) ---")
        for i, k in enumerate(sorted(keys)):
            if i >= limit:
                print(f"  ... 还有 {len(keys) - limit} 种未显示")
                break
            cnt = ctr[k]
            idx = first_index(k, rows)
            s = sums[idx] if idx >= 0 else {}
            extra = f" x{cnt}" if cnt > 1 else ""
            print(
                f"  [{i+1}]{extra} ID={s.get('漏洞ID','')} CVE={s.get('CVE编号','')} "
                f"容器={s.get('容器名称','') or s.get('容器ID','')[:12]} "
                f"IP={s.get('影响资产IP（私网）','')} 最近={s.get('最近一次发现时间','')}"
            )

    print_keys("测试中没有（原始有、整行不匹配）", disappeared_keys, orig_ctr, orig_rows, orig_sum)
    print_keys("测试中新出现（测试有、原始无相同整行）", appeared_keys, test_ctr, test_rows, test_sum)

    # 导出明细
    out = ROOT / "data" / "compare_fullrow_result.json"
    payload = {
        "method": "all_columns_exact_row_match",
        "columns": cols_o,
        "counts": {
            "original_rows": sum(orig_ctr.values()),
            "test_rows": sum(test_ctr.values()),
            "unchanged": unchanged_count,
            "disappeared": disappeared_count,
            "appeared": appeared_count,
        },
        "disappeared": [
            {**orig_sum[first_index(k, orig_rows)], "行数": orig_ctr[k], "整行": list(k)}
            for k in sorted(disappeared_keys)
        ],
        "appeared": [
            {**test_sum[first_index(k, test_rows)], "行数": test_ctr[k], "整行": list(k)}
            for k in sorted(appeared_keys)
        ],
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n明细: {out}")


if __name__ == "__main__":
    main()
