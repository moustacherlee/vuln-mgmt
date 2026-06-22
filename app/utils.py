import hashlib
import re


def slugify_field_key(label: str) -> str:
    s = re.sub(r"\s+", "_", label.strip().lower())
    ascii_s = re.sub(r"[^\w]", "", s)
    if ascii_s and len(ascii_s) >= 2:
        return ascii_s[:48]
    digest = hashlib.md5(label.encode("utf-8")).hexdigest()[:10]
    return f"cf_{digest}"
