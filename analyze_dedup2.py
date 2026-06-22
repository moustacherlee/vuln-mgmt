# -*- coding: utf-8 -*-
import pandas as pd
import re

path = r"d:\Cursor WorkSpace\漏洞管理\app_all.xlsx"
df = pd.read_excel(path)

desc_col = "漏洞说明"
cve_col = "CVE编号"
workload_col = "容器ID"
container_col = "容器名称"
image_col = "镜像名称"
id_col = "漏洞ID"
name_col = "漏洞名称"

# Sample descriptions
print("=== SAMPLE 漏洞说明 (first 2) ===")
for i in range(2):
    print(f"\n--- Row {i} ---")
    print(df.iloc[i][desc_col][:500])

# Try different component extraction patterns
sample = str(df.iloc[0][desc_col])
print("\n=== RAW DESC KEYS ===")
for line in sample.split("\n"):
    print(repr(line[:80]))

def extract_component_v2(desc):
    if pd.isna(desc):
        return None
    s = str(desc)
    # pattern after semicolon: 组件:xxx
    m = re.search(r"[;；]?\s*组件[:：]([^\n;；]+)", s)
    if m:
        return m.group(1).strip()
    m = re.search(r"组件[:：]([^\n]+)", s)
    return m.group(1).strip() if m else None

def extract_path_v2(desc):
    if pd.isna(desc):
        return None
    s = str(desc)
    m = re.search(r"路径[:：]([^\n]+)", s)
    return m.group(1).strip() if m else None

def extract_cve_base(cve):
    if pd.isna(cve):
        return None
    m = re.match(r"([A-Z]+-\d+-\d+|AVD-\d+-\d+)", str(cve))
    return m.group(1) if m else str(cve).split("(")[0].strip()

df["_component"] = df[desc_col].apply(extract_component_v2)
df["_path"] = df[desc_col].apply(extract_path_v2)
df["_cve_base"] = df[cve_col].apply(extract_cve_base)

print(f"\n组件提取: {df['_component'].notna().sum()}/249")
print(f"Sample components: {df['_component'].dropna().head(5).tolist()}")

# More dedup strategies
keys = [
    ("A. 漏洞ID (平台原始)", [id_col]),
    ("B. CVE + 容器ID", ["_cve_base", workload_col]),
    ("C. CVE + 容器名称 + 镜像", ["_cve_base", container_col, image_col]),
    ("D. CVE + 容器ID + 组件", ["_cve_base", workload_col, "_component"]),
    ("E. CVE + 容器ID + 路径", ["_cve_base", workload_col, "_path"]),
    ("F. CVE + 容器名称 + 组件", ["_cve_base", container_col, "_component"]),
    ("G. 漏洞名称 + 容器ID", [name_col, workload_col]),
    ("H. CVE + 组件 + 镜像 (跨容器)", ["_cve_base", "_component", image_col]),
    ("I. CVE + 镜像 (跨容器/实例)", ["_cve_base", image_col]),
    ("J. CVE only (最激进)", ["_cve_base"]),
]

print("\n=== DEDUP STRATEGIES ===")
print(f"{'Strategy':<40} {'Unique':>7} {'Removed':>8} {'Rate':>7}")
results = []
for name, k in keys:
    n = df.drop_duplicates(subset=k).shape[0]
    removed = len(df) - n
    rate = removed / len(df) * 100
    results.append((name, n, removed, rate))
    print(f"{name:<40} {n:>7} {removed:>8} {rate:>6.1f}%")

# Analyze duplicates for strategy C (CVE + container + image)
key_c = ["_cve_base", container_col, image_col]
dup_c = df[df.duplicated(subset=key_c, keep=False)].sort_values(key_c)
print(f"\n=== STRATEGY C DUPLICATES: {len(dup_c)} rows in dup groups ===")
if len(dup_c) > 0:
    sample_group = dup_c.groupby(key_c).size().sort_values(ascending=False).head(3)
    for idx, cnt in sample_group.items():
        cve, cont, img = idx
        mask = (df["_cve_base"] == cve) & (df[container_col] == cont) & (df[image_col] == img)
        g = df[mask]
        print(f"\n  Group: {cve} | {cont} | {cnt} rows")
        print(f"  漏洞IDs: {g[id_col].tolist()}")
        print(f"  组件: {g['_component'].tolist()}")
        print(f"  路径: {[p[:60] for p in g['_path'].tolist()]}")

# Strategy D duplicates
key_d = ["_cve_base", workload_col, "_component"]
dup_d = df[df.duplicated(subset=key_d, keep=False)]
print(f"\n=== STRATEGY D DUPLICATES: {len(dup_d)} rows ===")
if len(dup_d) > 0:
    sample = dup_d.groupby(key_d).size().sort_values(ascending=False).head(2)
    for idx, cnt in sample.items():
        cve, wl, comp = idx
        mask = (df["_cve_base"] == cve) & (df[workload_col] == wl) & (df["_component"] == comp)
        g = df[mask]
        print(f"\n  {cve} | {comp} | {cnt} rows")
        for _, r in g.iterrows():
            print(f"    path: {r['_path'][:80]}")

# Workload/container mapping
print("\n=== CONTAINER/WORKLOAD STATS ===")
print(f"Unique 容器ID: {df[workload_col].nunique()}")
print(f"Unique 容器名称: {df[container_col].nunique()}")
print(f"Unique 镜像: {df[image_col].nunique()}")
print(f"Unique CVE: {df['_cve_base'].nunique()}")

# Matrix: CVE x container
print("\n=== CVE x CONTAINER MATRIX (count) ===")
pivot = df.pivot_table(index="_cve_base", columns=container_col, values=id_col, aggfunc="count", fill_value=0)
print(pivot.to_string())

# Same image, same CVE, different containers
print("\n=== SAME CVE+IMAGE, MULTIPLE CONTAINERS ===")
g_img = df.groupby(["_cve_base", image_col])[container_col].nunique()
multi_cont = g_img[g_img > 1].sort_values(ascending=False).head(5)
for (cve, img), n in multi_cont.items():
    sub = df[(df["_cve_base"] == cve) & (df[image_col] == img)]
    containers = sub[container_col].unique().tolist()
    print(f"  {cve} on {n} containers: {containers}")
