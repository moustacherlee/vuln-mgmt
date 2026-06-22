# -*- coding: utf-8 -*-
"""系统报表导出模板（持久化）。"""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.config import SCOPE_ACTIVE, SCOPE_ALL, SCOPE_HISTORY
from app.models import ExportTemplate, ManagedSystem, User
from app.services.audit_service import log_action

VALID_SCOPES = frozenset({SCOPE_ACTIVE, SCOPE_HISTORY, SCOPE_ALL})


def _to_dict(row: ExportTemplate) -> dict:
    return {
        "id": row.id,
        "system_slug": row.system_slug,
        "name": row.name,
        "scope": row.scope,
        "fields": json.loads(row.fields_json),
        "is_default": row.is_default,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def list_templates(db: Session, system: ManagedSystem) -> list[dict]:
    rows = (
        db.query(ExportTemplate)
        .filter(ExportTemplate.system_slug == system.slug)
        .order_by(ExportTemplate.is_default.desc(), ExportTemplate.name)
        .all()
    )
    return [_to_dict(r) for r in rows]


def get_template(db: Session, system: ManagedSystem, template_id: str) -> ExportTemplate | None:
    return (
        db.query(ExportTemplate)
        .filter(ExportTemplate.system_slug == system.slug, ExportTemplate.id == template_id)
        .first()
    )


def _clear_default(db: Session, system_slug: str) -> None:
    db.query(ExportTemplate).filter(
        ExportTemplate.system_slug == system_slug,
        ExportTemplate.is_default.is_(True),
    ).update({"is_default": False})


def create_template(
    db: Session,
    system: ManagedSystem,
    *,
    name: str,
    fields: list[str],
    scope: str = SCOPE_ACTIVE,
    is_default: bool = False,
    user: User | None = None,
) -> dict:
    name = name.strip()
    if not name:
        raise ValueError("模板名称不能为空")
    if not fields:
        raise ValueError("请至少选择一个导出字段")
    scope = scope if scope in VALID_SCOPES else SCOPE_ACTIVE

    existing = (
        db.query(ExportTemplate)
        .filter(ExportTemplate.system_slug == system.slug, ExportTemplate.name == name)
        .first()
    )
    if existing:
        raise ValueError(f"模板「{name}」已存在，请换名或选择覆盖更新")

    if is_default:
        _clear_default(db, system.slug)

    row = ExportTemplate(
        system_slug=system.slug,
        name=name,
        scope=scope,
        fields_json=json.dumps(fields, ensure_ascii=False),
        is_default=is_default,
        created_by_id=user.id if user else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_action(db, user, "create", "export_template", row.id, {"system": system.slug, "name": name})
    return _to_dict(row)


def upsert_template(
    db: Session,
    system: ManagedSystem,
    *,
    name: str,
    fields: list[str],
    scope: str = SCOPE_ACTIVE,
    is_default: bool = False,
    user: User | None = None,
) -> dict:
    name = name.strip()
    if not name:
        raise ValueError("模板名称不能为空")
    if not fields:
        raise ValueError("请至少选择一个导出字段")
    scope = scope if scope in VALID_SCOPES else SCOPE_ACTIVE

    row = (
        db.query(ExportTemplate)
        .filter(ExportTemplate.system_slug == system.slug, ExportTemplate.name == name)
        .first()
    )
    if is_default:
        _clear_default(db, system.slug)

    if row:
        row.fields_json = json.dumps(fields, ensure_ascii=False)
        row.scope = scope
        row.is_default = is_default
        db.commit()
        db.refresh(row)
        log_action(db, user, "update", "export_template", row.id, {"system": system.slug, "name": name})
        return _to_dict(row)

    return create_template(
        db,
        system,
        name=name,
        fields=fields,
        scope=scope,
        is_default=is_default,
        user=user,
    )


def set_default_template(db: Session, system: ManagedSystem, template_id: str, user: User | None = None) -> dict:
    row = get_template(db, system, template_id)
    if not row:
        raise ValueError("模板不存在")
    _clear_default(db, system.slug)
    row.is_default = True
    db.commit()
    db.refresh(row)
    log_action(db, user, "update", "export_template", row.id, {"system": system.slug, "default": True})
    return _to_dict(row)


def delete_template(db: Session, system: ManagedSystem, template_id: str, user: User | None = None) -> None:
    row = get_template(db, system, template_id)
    if not row:
        raise ValueError("模板不存在")
    tid, name = row.id, row.name
    db.delete(row)
    db.commit()
    log_action(db, user, "delete", "export_template", tid, {"system": system.slug, "name": name})


def delete_templates_for_system(db: Session, system_slug: str) -> int:
    count = db.query(ExportTemplate).filter(ExportTemplate.system_slug == system_slug).delete()
    db.commit()
    return int(count or 0)
