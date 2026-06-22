# -*- coding: utf-8 -*-
import pandas as pd
import re

path = r"d:\Cursor WorkSpace\漏洞管理\app_all.xlsx"
df = pd.read_excel(path)

print("=== COLUMNS ===")
for i, c in enumerate(df.columns):
    print(f"{i:2d}. {c}")

print("\n=== BASIC STATS ===")
print(f"Total rows: {len(df)}")

cols = df.columns.tolist()
id_col = cols[0]
name_col = cols[1]
cve_col = cols[2]
asset_col = cols[5]
container_col = cols[16]
workload_id_col = cols[17]
image_col = cols[18]
desc_col = cols[22]
status_col = cols[23]
scan_col = cols[27]

print(f"Unique 漏洞ID: {df[id_col].nunique()}")
print(f"Unique CVE编号: {df[cve_col].nunique()}")


def extract_component(desc):
    if pd.isna(desc):
        return None
    m = re.search(r"组件:([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


def extract_path(desc):
    if pd.isna(desc):
        return None
    m = re.search(r"路径:([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


def extract_cve_base(cve):
    if pd.isna(cve):
        return None
    m = re.match(r"([A-Z]+-\d+-\d+|AVD-\d+-\d+)", str(cve))
    return m.group(1) if m else str(cve).split("(")[0].strip()


df["_component"] = df[desc_col].apply(extract_component)
df["_path"] = df[desc_col].apply(extract_path)
df["_cve_base"] = df[cve_col].apply(extract_cve_base)

keys_to_test = [
    ("漏洞ID", [id_col]),
    ("CVE + 工作负载ID", [cve_col, workload_id_col]),
    ("CVE_base + 工作负载ID", ["_cve_base", workload_id_col]),
    ("CVE + 容器名称 + 镜像", [cve_col, container_col, image_col]),
    ("CVE_base + 容器 + 组件", ["_cve_base", container_col, "_component"]),
    ("CVE_base + 工作负载ID + 组件", ["_cve_base", workload_id_col, "_component"]),
    ("CVE_base + 工作负载ID + 路径", ["_cve_base", workload_id_col, "_path"]),
    ("漏洞名称 + 工作负载ID", [name_col, workload_id_col]),
    (
        "CVE_base + 影响资产ID + 容器 + 组件",
        ["_cve_base", asset_col, container_col, "_component"],
    ),
    (
        "CVE_base + 影响资产ID + 工作负载ID + 组件",
        ["_cve_base", asset_col, workload_id_col, "_component"],
    ),
    ("CVE_base + 工作负载ID + 组件 + 路径", ["_cve_base", workload_id_col, "_component", "_path"]),
]

print("\n=== DEDUP KEY COMPARISON ===")
print(f"{'Key':<45} {'Unique':>8} {'Dup Rows':>10} {'Reduction':>10}")
for name, keys in keys_to_test:
    n_unique = df.drop_duplicates(subset=keys).shape[0]
    dup = len(df) - n_unique
    pct = dup / len(df) * 100
    print(f"{name:<45} {n_unique:>8} {dup:>10} {pct:>9.1f}%")

dup_ids = df[df.duplicated(subset=[id_col], keep=False)]
print(f"\nDuplicate 漏洞ID rows: {len(dup_ids)}")

print("\n=== SAME CVE+WORKLOAD WITH MULTIPLE 漏洞ID (top 10) ===")
g = (
    df.groupby(["_cve_base", workload_id_col])
    .agg(count=(id_col, "count"), components=("_component", lambda x: list(set(x))))
    .reset_index()
)
multi = g[g["count"] > 1].sort_values("count", ascending=False).head(10)
for _, row in multi.iterrows():
    print(
        f"  {row['_cve_base']} @ {row[workload_id_col][:16]}... -> "
        f"{row['count']} records, components={row['components']}"
    )

print("\n=== SAME WORKLOAD+COMPONENT WITH MULTIPLE CVE (sample) ===")
g2 = (
    df.groupby([workload_id_col, "_component"])
    .agg(count=(id_col, "count"), cves=("_cve_base", lambda x: list(set(x))))
    .reset_index()
)
multi2 = g2[(g2["count"] > 1) & (g2["cves"].apply(len) > 1)].head(5)
for _, row in multi2.iterrows():
    print(f"  component={row['_component']}, cves={row['cves']}")

print("\n=== 漏洞状态分布 ===")
print(df[status_col].value_counts().to_string())

print("\n=== 扫描类型 ===")
print(df[scan_col].value_counts().to_string())

# Analyze what differs within duplicate groups for best key
best_key = ["_cve_base", workload_id_col, "_component"]
print(f"\n=== WITHIN-GROUP DIFFERENCES (key: {best_key}) ===")
dup_groups = df[df.duplicated(subset=best_key, keep=False)].sort_values(best_key)
if len(dup_groups) == 0:
    print("No duplicates for this key - it's already unique!")
else:
    sample_keys = dup_groups[best_key].drop_duplicates().head(3)
    for _, sk in sample_keys.iterrows():
        mask = True
        for k in best_key:
            mask = mask & (df[k] == sk[k])
        group = df[mask]
        print(f"\nGroup: cve={sk['_cve_base']}, component={sk['_component']}")
        print(f"  Rows: {len(group)}, 漏洞IDs: {group[id_col].tolist()}")
        diff_cols = []
        for c in df.columns:
            if c.startswith("_"):
                continue
            if group[c].nunique() > 1:
                diff_cols.append(c)
        print(f"  Columns that differ: {diff_cols}")

# Cross-container same CVE
print("\n=== CVE APPEARING ON MULTIPLE WORKLOADS (top CVEs) ===")
cve_wl = df.groupby("_cve_base")[workload_id_col].nunique().sort_values(ascending=False).head(10)
for cve, n in cve_wl.items():
    print(f"  {cve}: {n} workloads")

# Component null check
print(f"\n=== 组件提取成功率 ===")
print(f"有组件: {df['_component'].notna().sum()}, 无组件: {df['_component'].isna().sum()}")
print(f"有路径: {df['_path'].notna().sum()}, 无路径: {df['_path'].isna().sum()}")
