import json
import re

from sqlalchemy.orm import Session

from app.models import CustomFieldDefinition, CustomFieldValue, User
from app.services.audit_service import log_action
from app.utils import slugify_field_key

FIELD_TYPES = ("text", "select", "number", "date")


def parse_options(raw: str | None) -> list[str]:
    if not raw:
        return []
    raw = raw.strip()
    if raw.startswith("["):
        try:
            return [str(x).strip() for x in json.loads(raw) if str(x).strip()]
        except json.JSONDecodeError:
            pass
    return [x.strip() for x in re.split(r"[,，\n]", raw) if x.strip()]


def serialize_options(options: list[str]) -> str:
    return json.dumps(options, ensure_ascii=False)


def list_definitions(db: Session, active_only: bool = True) -> list[CustomFieldDefinition]:
    q = db.query(CustomFieldDefinition)
    if active_only:
        q = q.filter(CustomFieldDefinition.is_active.is_(True))
    return q.order_by(CustomFieldDefinition.sort_order, CustomFieldDefinition.id).all()


def get_definition(db: Session, field_id: int) -> CustomFieldDefinition | None:
    return db.query(CustomFieldDefinition).filter(CustomFieldDefinition.id == field_id).first()


def create_definition(
    db: Session,
    label: str,
    field_type: str = "text",
    options: list[str] | None = None,
    show_in_table: bool = True,
    show_in_filter: bool = True,
    field_key: str | None = None,
    user: User | None = None,
) -> CustomFieldDefinition:
    if field_type not in FIELD_TYPES:
        raise ValueError(f"字段类型必须是: {', '.join(FIELD_TYPES)}")

    key = field_key or slugify_field_key(label)
    if db.query(CustomFieldDefinition).filter(CustomFieldDefinition.field_key == key).first():
        raise ValueError(f"字段键 {key} 已存在，请换一个名称")

    row = CustomFieldDefinition(
        field_key=key,
        label=label.strip(),
        field_type=field_type,
        options=serialize_options(options or []) if field_type == "select" else None,
        show_in_table=show_in_table,
        show_in_filter=show_in_filter,
        sort_order=db.query(CustomFieldDefinition).count(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_action(db, user, "create", "custom_field", str(row.id), {"label": label, "field_key": key})
    return row


def update_definition(
    db: Session,
    field_id: int,
    user: User | None = None,
    **kwargs,
) -> CustomFieldDefinition | None:
    row = get_definition(db, field_id)
    if not row:
        return None

    if "label" in kwargs and kwargs["label"]:
        row.label = kwargs["label"].strip()
    if "field_type" in kwargs and kwargs["field_type"]:
        if kwargs["field_type"] not in FIELD_TYPES:
            raise ValueError("无效的字段类型")
        row.field_type = kwargs["field_type"]
    if "options" in kwargs:
        row.options = serialize_options(kwargs["options"] or [])
    if "show_in_table" in kwargs:
        row.show_in_table = bool(kwargs["show_in_table"])
    if "show_in_filter" in kwargs:
        row.show_in_filter = bool(kwargs["show_in_filter"])
    if "sort_order" in kwargs:
        row.sort_order = int(kwargs["sort_order"])

    db.commit()
    db.refresh(row)
    log_action(db, user, "update", "custom_field", str(field_id), kwargs)
    return row


def delete_definition(db: Session, field_id: int, user: User | None = None) -> bool:
    row = get_definition(db, field_id)
    if not row:
        return False
    row.is_active = False
    db.commit()
    log_action(db, user, "delete", "custom_field", str(field_id), {"label": row.label})
    return True


def get_values_map(db: Session, vuln_ids: list[int]) -> dict[int, dict[str, str]]:
    if not vuln_ids:
        return {}

    rows = (
        db.query(CustomFieldValue, CustomFieldDefinition)
        .join(CustomFieldDefinition, CustomFieldValue.field_id == CustomFieldDefinition.id)
        .filter(
            CustomFieldValue.vulnerability_id.in_(vuln_ids),
            CustomFieldDefinition.is_active.is_(True),
        )
        .all()
    )
    result: dict[int, dict[str, str]] = {}
    for val, defn in rows:
        result.setdefault(val.vulnerability_id, {})[defn.field_key] = val.value or ""
    return result


def get_values_for_vuln(db: Session, vuln_id: int) -> dict[str, str]:
    return get_values_map(db, [vuln_id]).get(vuln_id, {})


def set_values_for_vuln(
    db: Session,
    vuln_id: int,
    values: dict[str, str],
    user: User | None = None,
) -> dict[str, str]:
    if not values:
        return get_values_for_vuln(db, vuln_id)

    defs = {d.field_key: d for d in list_definitions(db)}
    for key, val in values.items():
        defn = defs.get(key)
        if not defn:
            continue
        existing = (
            db.query(CustomFieldValue)
            .filter(CustomFieldValue.vulnerability_id == vuln_id, CustomFieldValue.field_id == defn.id)
            .first()
        )
        cleaned = (val or "").strip()
        if existing:
            existing.value = cleaned or None
        elif cleaned:
            db.add(CustomFieldValue(vulnerability_id=vuln_id, field_id=defn.id, value=cleaned))

    db.commit()
    log_action(db, user, "update", "custom_field_values", str(vuln_id), values)
    return get_values_for_vuln(db, vuln_id)


def definition_to_dict(defn: CustomFieldDefinition) -> dict:
    return {
        "id": defn.id,
        "field_key": defn.field_key,
        "label": defn.label,
        "field_type": defn.field_type,
        "options": parse_options(defn.options),
        "show_in_table": defn.show_in_table,
        "show_in_filter": defn.show_in_filter,
        "sort_order": defn.sort_order,
    }


def get_filter_options(db: Session, field_key: str, scope_vuln_ids: list[int] | None = None) -> list[str]:
    defn = (
        db.query(CustomFieldDefinition)
        .filter(CustomFieldDefinition.field_key == field_key, CustomFieldDefinition.is_active.is_(True))
        .first()
    )
    if not defn:
        return []

    q = db.query(CustomFieldValue.value).filter(
        CustomFieldValue.field_id == defn.id,
        CustomFieldValue.value.isnot(None),
        CustomFieldValue.value != "",
    )
    if scope_vuln_ids is not None:
        q = q.filter(CustomFieldValue.vulnerability_id.in_(scope_vuln_ids))

    rows = q.distinct().order_by(CustomFieldValue.value).limit(500).all()
    return sorted({r[0] for r in rows if r[0]})
