#!/usr/bin/env python3
"""对比两份扫描 Excel：按 18 列业务字段全量匹配找出消失 / 新增 / 不变。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.business_key import compute_match_key_from_record
from app.parser import parse_excel


def summarize_row(r: dict) -> dict:
    return {
        "漏洞ID": r.get("source_vuln_id") or "",
        "CVE": r.get("cve_base") or r.get("cve_number") or "",
        "容器/工作负载": r.get("workload_id") or r.get("container_name") or r.get("container_id") or "",
        "资产IP": r.get("asset_ip") or "",
        "漏洞名称": (r.get("vuln_name") or "")[:60],
        "match_key": r.get("match_key") or compute_match_key_from_record(r),
    }


def load_match_keys(path: Path) -> tuple[list[dict], dict[str, list[dict]]]:
    records = parse_excel(path.read_bytes())
    by_key: dict[str, list[dict]] = {}
    for r in records:
        mk = r.get("match_key") or compute_match_key_from_record(r)
        by_key.setdefault(mk, []).append(r)
    return records, by_key


def main() -> None:
    orig_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "compare_orig.xlsx"
    test_path = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "data" / "compare_test.xlsx"

    orig_rows, orig_map = load_match_keys(orig_path)
    test_rows, test_map = load_match_keys(test_path)

    orig_keys = set(orig_map)
    test_keys = set(test_map)

    unchanged = orig_keys & test_keys
    disappeared = orig_keys - test_keys
    appeared = test_keys - orig_keys

    print("=" * 60)
    print(f"原始数据: {orig_path.name}  行数 {len(orig_rows)}  业务键 {len(orig_keys)}")
    print(f"测试数据: {test_path.name}  行数 {len(test_rows)}  业务键 {len(test_keys)}")
    print("=" * 60)
    print(f"保持不变: {len(unchanged)}")
    print(f"测试中没有(消失): {len(disappeared)}")
    print(f"测试中新出现: {len(appeared)}")
    print(f"对账: 原始 {len(orig_keys)} = 不变 {len(unchanged)} + 消失 {len(disappeared)}")
    print(f"对账: 测试 {len(test_keys)} = 不变 {len(unchanged)} + 新增 {len(appeared)}")
    print()

    def print_section(title: str, keys: set[str], src: dict[str, list[dict]], limit: int = 50) -> None:
        print(f"\n--- {title} ({len(keys)} 条) ---")
        for i, mk in enumerate(sorted(keys)):
            if i >= limit:
                print(f"... 还有 {len(keys) - limit} 条未显示")
                break
            row = summarize_row(src[mk][0])
            print(
                f"  [{i+1}] CVE={row['CVE']} | {row['容器/工作负载']}"
                f" | IP={row['资产IP']} | 原ID={row['漏洞ID']}"
            )
            if len(src[mk]) > 1:
                print(f"       (同业务键 {len(src[mk])} 行)")

    print_section("测试中没有的漏洞（原始有 → 视为关闭）", disappeared, orig_map)
    print_section("测试中新出现的漏洞", appeared, test_map)

    out = ROOT / "data" / "compare_result.json"
    payload = {
        "original_file": str(orig_path),
        "test_file": str(test_path),
        "counts": {
            "original_rows": len(orig_rows),
            "test_rows": len(test_rows),
            "unchanged": len(unchanged),
            "disappeared": len(disappeared),
            "appeared": len(appeared),
        },
        "unchanged": [summarize_row(orig_map[k][0]) for k in sorted(unchanged)],
        "disappeared": [summarize_row(orig_map[k][0]) for k in sorted(disappeared)],
        "appeared": [summarize_row(test_map[k][0]) for k in sorted(appeared)],
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n完整明细已写入: {out}")


if __name__ == "__main__":
    main()
