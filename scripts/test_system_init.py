#!/usr/bin/env python3
import json
import sys
import uuid
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
FILE = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("/tmp/raw_init.xlsx")


def post_multipart(url, files, headers):
    boundary = uuid.uuid4().hex
    body = b""
    for k, (fn, content, ctype) in files.items():
        body += f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: {ctype}\r\n\r\n'.encode()
        body += content + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    h = dict(headers)
    h["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    req = Request(url, data=body, headers=h, method="POST")
    with urlopen(req) as resp:
        return resp.status, json.loads(resp.read())


req = Request(
    f"{BASE}/api/auth/login",
    data=json.dumps({"username": "admin", "password": "admin123"}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urlopen(req) as resp:
    token = json.loads(resp.read())["access_token"]
headers = {"Authorization": f"Bearer {token}"}
content = FILE.read_bytes()
params = urlencode({"display_name": "容器扫描原始", "table_name": "scan_raw"})
url = f"{BASE}/api/systems/init?{params}"
status, data = post_multipart(
    url,
    {"file": (FILE.name, content, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    headers,
)
print("init", status, data)
slug = data["system"]["slug"]
req = Request(f"{BASE}/api/systems/{slug}/records?limit=3", headers=headers)
with urlopen(req) as resp:
    rec = json.loads(resp.read())
print("total", rec["total"])
