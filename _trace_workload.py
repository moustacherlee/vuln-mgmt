# -*- coding: utf-8 -*-
"""追踪 workload_id 生成路径 - 容器行 vs 主机行"""
import hashlib
import re
import openpyxl


def _norm(value):
    if value is None:
        return ''
    s = str(value).strip()
    return '' if s.lower() in ('nan', 'none', '<na>') else s.lower()


def extract_software(desc):
    if desc is None:
        return None
    m = re.search(r'软件[:：]([^\n]+)', str(desc))
    return m.group(1).strip() if m else None


def extract_path(desc):
    if desc is None:
        return None
    m = re.search(r'路径[:：]([^\n]+)', str(desc))
    return m.group(1).strip() if m else None


def extract_cve_base(cve):
    if cve is None:
        return None
    s = str(cve).strip()
    m = re.match(r'([A-Z]+-\d+-\d+|AVD-\d+-\d+)', s)
    return m.group(1) if m else s.split('(')[0].strip()


def extract_container_name_from_desc(desc):
    if desc is None:
        return None
    m = re.search(r'ContainerName\s*[:：]\s*([^,;\n]+)', str(desc), re.IGNORECASE)
    if not m:
        return None
    name = m.group(1).strip()
    return None if name.lower() in ('nan', 'none', 'null', '-') else name


def _resolve_container_name(row_dict, desc_raw):
    name = row_dict.get('容器名称', '')
    if name:
        return name
    from_desc = extract_container_name_from_desc(desc_raw)
    if from_desc:
        return from_desc
    return ''


def _resolve_workload_id(row_dict, container_name):
    if container_name:
        return container_name
    for col in ('工作负载ID', '容器ID', '容器名称'):
        v = row_dict.get(col, '')
        if v:
            return v
    return ''


def compute_identity_key(record):
    cve = _norm(record.get('cve_base')) or _norm(record.get('cve_number'))
    workload = (
        _norm(record.get('workload_id'))
        or _norm(record.get('container_id'))
        or _norm(record.get('container_name'))
    )
    software = _norm(record.get('software'))
    jar_path = _norm(record.get('jar_path'))

    if not cve and not software:
        fallback = '|'.join(filter(None, [
            _norm(record.get('vuln_name')),
            _norm(record.get('image_name')),
            _norm(record.get('asset_ip')),
        ]))
        if fallback:
            return 'fb:' + hashlib.sha256(fallback.encode()).hexdigest()[:24]
        return 'fb:' + hashlib.sha256(_norm(record.get('source_vuln_id')).encode()).hexdigest()[:24]

    parts = [cve, workload, software]
    if jar_path:
        parts.append(jar_path)
    return '|'.join(parts)


def identity_key_hash(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def main():
    wb = openpyxl.load_workbook(r'C:\Users\PC\Desktop\Summary.xlsx')
    ws = wb.active

    headers = []
    for col in range(1, ws.max_column + 1):
        h = ws.cell(row=1, column=col).value
        headers.append(h.strip() if h else None)

    all_rows = []
    for row_idx in range(2, ws.max_row + 1):
        row_dict = {}
        for col in range(1, ws.max_column + 1):
            h = headers[col - 1]
            v = ws.cell(row=row_idx, column=col).value
            if h:
                row_dict[h] = str(v).strip() if v is not None else ''
        row_dict['_row_num'] = row_idx - 1
        all_rows.append(row_dict)

    # ================================================================
    # Case A: 主机漏洞 (第1行) - workload_id 为空
    # ================================================================
    print('=' * 90)
    print('  Case A: HOST vulnerability (Row 1: glib2 on CNABIQLCTRCLS03)')
    print('  No container/K8s -> workload_id = "" -> fingerprint = CVE+software+path')
    print('=' * 90)

    host_row = all_rows[0]
    desc = host_row.get('漏洞说明', '')

    print(f"""
  Raw columns:
    container_name = "{host_row.get('容器名称', '')}"
    container_id   = "{host_row.get('容器ID', '')}"
    workload_id    = "{host_row.get('工作负载ID', '')}"
    cluster_name   = "{host_row.get('集群名称', '')}"
    cluster_id     = "{host_row.get('集群ID', '')}"
    CVE            = "{host_row.get('CVE编号', '')}"
""")

    c_base = extract_cve_base(host_row.get('CVE编号', ''))
    soft = extract_software(desc) or ''
    path = extract_path(desc) or ''
    c_name = _resolve_container_name(host_row, desc)
    w_id = _resolve_workload_id(host_row, c_name)

    print(f"""
  Parsed:
    cve_base       = "{c_base}"
    software       = "{soft}"
    jar_path       = "{path}"
    container_name = "{c_name}"  <- EMPTY
    workload_id    = "{w_id}"      <- EMPTY (host vuln)

  >> compute_identity_key:
    cve      = _norm("{c_base}") = "{_norm(c_base)}"
    workload = _norm("")  = ""    <-- EMPTY! No container info
    software = _norm("{soft}") = "{_norm(soft)}"
    jar_path = _norm("{path}") = "{_norm(path)}"

    identity_key = "{_norm(c_base)}||{_norm(soft)}|{_norm(path)}"
                    ^^  ^^
                    ||  workload is empty string -> two consecutive pipes!

    SHA-256 = {identity_key_hash(compute_identity_key({
        'cve_base': c_base, 'workload_id': w_id, 'software': soft,
        'jar_path': path, 'container_name': c_name, 'cve_number': host_row.get('CVE编号','')
    }))}
""")

    # ================================================================
    # Case B: 容器漏洞 (第16行)
    # ================================================================
    print('=' * 90)
    print('  Case B: CONTAINER vulnerability (Row 16: Spring Cloud Gateway)')
    print('  Has container/K8s -> workload_id = container_name -> finer fingerprint')
    print('=' * 90)

    container_row = all_rows[15]
    desc2 = container_row.get('漏洞说明', '')

    print(f"""
  Raw columns:
    container_name = "{container_row.get('容器名称', '')}"
    container_id   = "{container_row.get('容器ID', '')}"
    workload_id    = "{container_row.get('工作负载ID', '')}"
    cluster_name   = "{container_row.get('集群名称', '')}"
    cluster_id     = "{container_row.get('集群ID', '')}"
    namespace      = "{container_row.get('命名空间', '')}"
    image_name     = "{container_row.get('镜像名称', '')}"
    CVE            = "{container_row.get('CVE编号', '')}"
""")

    c_base2 = extract_cve_base(container_row.get('CVE编号', ''))
    soft2 = extract_software(desc2) or ''
    path2 = extract_path(desc2) or ''
    c_name2 = _resolve_container_name(container_row, desc2)
    w_id2 = _resolve_workload_id(container_row, c_name2)

    print(f"""
  Parsed:
    cve_base       = "{c_base2}"
    software       = "{soft2}"
    jar_path       = "{path2 or '(none)'}"
    container_name = "{c_name2}"  <- HAS VALUE
    workload_id    = "{w_id2}"      <- SAME as container_name!

  >> compute_identity_key:
    cve      = _norm("{c_base2}") = "{_norm(c_base2)}"
    workload = _norm("{w_id2}") = "{_norm(w_id2)}"  <-- "fis"! Not empty!
    software = _norm("{soft2}") = "{_norm(soft2)}"

    identity_key = "{_norm(c_base2)}|{_norm(w_id2)}|{_norm(soft2)}"
                    ^              ^             ^
                    CVE           workload=fis   software

    SHA-256 = {identity_key_hash(compute_identity_key({
        'cve_base': c_base2, 'cve_number': container_row.get('CVE编号',''),
        'workload_id': w_id2, 'software': soft2, 'jar_path': path2,
        'container_name': c_name2, 'container_id': container_row.get('容器ID','')
    }))}
""")

    # ================================================================
    # Case C: 对比 - same CVE+software, different containers
    # ================================================================
    print('=' * 90)
    print('  Case C: SAME CVE+software, DIFFERENT containers -> different fingerprints!')
    print('=' * 90)

    from collections import defaultdict
    groups = defaultdict(list)
    for row in all_rows:
        d = row.get('漏洞说明', '')
        cb = extract_cve_base(row.get('CVE编号', ''))
        sw = extract_software(d) or ''
        cn = row.get('容器名称', '') or extract_container_name_from_desc(d) or ''
        if cb and sw:
            key = f"{cb}|{sw}"
            groups[key].append((row['_row_num'], cn))

    shown = 0
    for key, entries in sorted(groups.items(), key=lambda x: -len(set(c for _, c in x[1]))):
        unique_containers = sorted(set(c for _, c in entries if c))
        if len(unique_containers) >= 2 and shown < 2:
            cb, sw = key.split('|', 1)
            cve_clean = _norm(cb)
            sw_clean = _norm(sw)
            print(f"""
  CVE: {cb}   Software: {sw}
  Found in {len(entries)} rows across {len(unique_containers)} different containers:

  Containers: {unique_containers}

  Fingerprint comparison:""")
            for c in unique_containers[:4]:
                parts = [cve_clean, _norm(c), sw_clean]
                ik = '|'.join(parts)
                fph = identity_key_hash(ik)
                print(f'    workload="{c:20s}" -> ik="{ik}"')
                print(f'                          -> SHA256={fph}')

            # Also show host version
            parts_host = [cve_clean, '', sw_clean]
            ik_host = '|'.join(parts_host)
            fph_host = identity_key_hash(ik_host)
            print(f'    workload="(host, no container)"  -> ik="{ik_host}"')
            print(f'                                     -> SHA256={fph_host}')

            print(f"""
  RESULT: Different workload -> different identity_key -> different SHA-256
  -> Each container gets its OWN row in the database!
""")
            shown += 1

    # ================================================================
    # Summary diagram
    # ================================================================
    print("""\
================================================================================
  SUMMARY: How workload_id is resolved
================================================================================

  _resolve_workload_id(row, container_name):
  |
  +-- container_name is truthy?
  |     YES -> return container_name directly   <-- "fis" -> returns "fis"
  |     NO  -> try columns in order:
  |             "工作负载ID" -> "容器ID" -> "容器名称"
  |           first non-empty wins
  |           all empty -> return ""
  |
  +-- In compute_identity_key():
       workload = _norm(workload_id) or _norm(container_id) or _norm(container_name)
       (triple fallback ensures workload is never lost even if _resolve_workload_id fails)

  FOR Summary.xlsx:
    76 rows:  host-level     -> workload=""     -> fingerprint = CVE||software|path
   299 rows:  container-level -> workload="fis"  -> fingerprint = CVE|fis|software
                                  workload="oms"  -> fingerprint = CVE|oms|software
                                  etc.

  Each unique (CVE, workload, software) tuple = 1 database row = 1 vulnerability instance
""")

    # stats
    host_count = sum(1 for r in all_rows if not r.get('容器名称', '') and not extract_container_name_from_desc(r.get('漏洞说明', '')))
    container_count = len(all_rows) - host_count

    # unique fingerprints
    all_fps = set()
    for row in all_rows:
        d = row.get('漏洞说明', '')
        cb = extract_cve_base(row.get('CVE编号', ''))
        sw = extract_software(d) or ''
        pt = extract_path(d) or ''
        cn = row.get('容器名称', '') or extract_container_name_from_desc(d) or ''
        wid = cn  # = _resolve_workload_id result
        rec = {'cve_base': cb, 'workload_id': wid, 'software': sw,
               'jar_path': pt, 'container_name': cn, 'container_id': row.get('容器ID',''),
               'cve_number': row.get('CVE编号','')}
        all_fps.add(identity_key_hash(compute_identity_key(rec)))

    print(f"""  Stats for Summary.xlsx:
    Total rows:        375
    Host-level rows:   {host_count}  (no container info)
    Container-level:   {container_count}  (has container name/ID)
    Unique fingerprints: {len(all_fps)}  (actual DB row count after dedup)
    Dedup ratio:       {375} -> {len(all_fps)} rows (merged {(375 - len(all_fps))} duplicates)
""")


if __name__ == '__main__':
    main()
