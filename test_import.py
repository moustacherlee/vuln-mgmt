# -*- coding: utf-8 -*-
from io import BytesIO

import pandas as pd

from app.database import SessionLocal, init_db
from app.parser import parse_excel
from app.services.vuln_service import get_stats, sync_from_import

init_db()
content = open("app_all.xlsx", "rb").read()
raw = len(pd.read_excel(BytesIO(content)))
records = parse_excel(content)
print(f"Raw rows: {raw}, Parsed: {len(records)}")

db = SessionLocal()
r = sync_from_import(db, raw, records)
print("Import 1:", r.model_dump())
print("Stats:", get_stats(db))
db.close()
