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
asset_col = "影响资产ID "
ip_col = "影响资产IP（私网）"
cluster_col = "集群名称"
ns_col = "命名空间"
first_seen = "首次发现时间"
last_seen = "最近一次发现时间"


def extract_software(desc):
    if pd.isna(desc):
        return None
    m = re.search(r"软件[:：]([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


def extract_path(desc):
    if pd.isna(desc):
        return None
    m = re.search(r"路径[:：]([^\n]+)", str(desc))
    return m.group(1).strip() if m else None


def extract_cve_base(cve):
    if pd.isna(cve):
        return None
    m = re.match(r"([A-Z]+-\d+-\d+|AVD-\d+-\d+)", str(cve))
    return m.group(1) if m else str(cve).split("(")[0].strip()


df["_software"] = df[desc_col].apply(extract_software)
df["_path"] = df[desc_col].apply(extract_path)
df["_cve_base"] = df[cve_col].apply(extract_cve_base)

print(f"软件提取: {df['_software'].notna().sum()}/249")

# Full dedup matrix with software
keys = [
    ("1. 漏洞ID", [id_col]),
    ("2. CVE + 容器ID", ["_cve_base", workload_col]),
    ("3. CVE + 容器ID + 软件", ["_cve_base", workload_col, "_software"]),
    ("4. CVE + 容器ID + 路径", ["_cve_base", workload_col, "_path"]),
    ("5. CVE + 容器名称 + 镜像", ["_cve_base", container_col, image_col]),
    ("6. CVE + 容器名称 + 镜像 + 软件", ["_cve_base", container_col, image_col, "_software"]),
    ("7. CVE + 容器名称 + 软件", ["_cve_base", container_col, "_software"]),
    ("8. CVE + 镜像 + 软件", ["_cve_base", image_col, "_software"]),
    ("9. CVE + 软件 (全局)", ["_cve_base", "_software"]),
    ("10. CVE + 容器名称 + 路径", ["_cve_base", container_col, "_path"]),
]

print("\n=== RECOMMENDED DEDUP KEYS ===")
for name, k in keys:
    n = df.drop_duplicates(subset=k).shape[0]
    print(f"{name:<45} -> {n:>3} unique (remove {len(df)-n:>3}, {100*(len(df)-n)/len(df):.1f}%)")

# Investigate strategy 5 duplicates - what's different between dup rows?
key5 = ["_cve_base", container_col, image_col]
dups = df[df.duplicated(subset=key5, keep=False)].sort_values(key5)
print(f"\n=== ANALYZE 72 DUPLICATE ROWS (CVE+容器名+镜像) ===")
groups = dups.groupby(key5)
print(f"Duplicate groups: {len(groups)}")

diff_summary = {"容器ID": 0, "影响资产ID": 0, "IP": 0, "首次发现时间": 0, "路径相同": 0, "软件相同": 0, "total_groups": 0}
for key, g in groups:
    diff_summary["total_groups"] += 1
    if g[workload_col].nunique() > 1:
        diff_summary["容器ID"] += 1
    if g[asset_col].nunique() > 1:
        diff_summary["影响资产ID"] += 1
    if g[ip_col].nunique() > 1:
        diff_summary["IP"] += 1
    if g[first_seen].nunique() > 1:
        diff_summary["首次发现时间"] += 1
    if g["_path"].nunique() == 1:
        diff_summary["路径相同"] += 1
    if g["_software"].nunique() == 1:
        diff_summary["软件相同"] += 1

print("Within duplicate groups:")
for k, v in diff_summary.items():
    print(f"  {k}: {v}")

# Show 2 detailed examples
print("\n=== DETAILED DUPLICATE EXAMPLES ===")
for i, (key, g) in enumerate(groups):
    if i >= 3:
        break
    cve, cont, img = key
    print(f"\n--- {cve} | {cont} ---")
    cols_show = [id_col, workload_col, asset_col, ip_col, cluster_col, first_seen, last_seen, "_software", "_path"]
    for _, r in g.iterrows():
        print(f"  ID={r[id_col]}, 容器ID={r[workload_col][:20]}..., IP={r[ip_col]}, 首次={r[first_seen]}, 软件={r['_software']}")

# Check if 容器ID level is truly unique per pod replica
print("\n=== CONTAINER ID vs CONTAINER NAME ===")
name_id = df.groupby(container_col)[workload_col].nunique()
print(name_id.sort_values(ascending=False).to_string())

# Optimal business key recommendation
print("\n=== BUSINESS VULN COUNT ===")
# Per remediation unit: usually fix at image/build level
for strategy, k in [
    ("按镜像+CVE+软件 (修复单元)", ["_cve_base", image_col, "_software"]),
    ("按容器服务+CVE+软件 (部署单元)", ["_cve_base", container_col, "_software"]),
    ("按容器实例+CVE+软件 (最细粒度)", ["_cve_base", workload_col, "_software"]),
    ("按CVE+软件 (组件级)", ["_cve_base", "_software"]),
]:
    n = df.drop_duplicates(subset=k).shape[0]
    print(f"  {strategy}: {n}")

# List unique software per CVE
print("\n=== CVE -> 受影响软件 ===")
for cve in sorted(df["_cve_base"].unique()):
    sw = df[df["_cve_base"] == cve]["_software"].unique().tolist()
    print(f"  {cve}: {sw}")
