"""Сервис динамических атрибутов (EAV): чтение конфигурации, валидация и сохранение."""
import os
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from fastapi import UploadFile
from sqlalchemy.orm import Session

from database import UPLOADS_DIR
from models import (
    AttributeDefinition,
    EntityAttributeValue,
    Ticket,
    TicketAttachment,
    TicketAttributeValue,
    TicketTypeAttribute,
    User,
)


ALLOWED_UPLOAD_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".pdf", ".txt", ".csv", ".doc", ".docx", ".xls", ".xlsx", ".zip",
}


def is_valid_file_magic(ext: str, data: bytes) -> bool:
    """Проверяет сигнатуру (magic bytes) для изображений, PDF и архивов."""
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == ".pdf":
        return data.startswith(b"%PDF-")
    if ext in (".zip", ".docx", ".xlsx"):
        return data.startswith(b"PK\x03\x04")
    return True


def get_type_field_configs(
    db: Session, ticket_type_id: int, user_role: str
) -> List[Dict[str, Any]]:
    """Возвращает упорядоченный список конфигураций кастомных полей для типа заявки и роли."""
    links = (
        db.query(TicketTypeAttribute)
        .join(AttributeDefinition, TicketTypeAttribute.attribute_id == AttributeDefinition.id)
        .filter(
            TicketTypeAttribute.ticket_type_id == ticket_type_id,
            AttributeDefinition.is_active.is_(True),
        )
        .order_by(TicketTypeAttribute.sort_order, TicketTypeAttribute.id)
        .all()
    )

    configs: List[Dict[str, Any]] = []
    for link in links:
        attr = link.attribute
        visible_roles = link.visible_roles_json
        if visible_roles and user_role not in visible_roles:
            continue
        editable_roles = link.editable_roles_json
        can_edit = True if not editable_roles else (user_role in editable_roles)
        required = (
            link.is_required_override
            if link.is_required_override is not None
            else attr.is_required
        )
        cfg = attr.config_json if isinstance(attr.config_json, dict) else {}
        configs.append(
            {
                "attribute_id": attr.id,
                "code": attr.code,
                "label": attr.label,
                "field_type": attr.field_type,
                "placeholder": attr.placeholder or "",
                "help_text": attr.help_text or "",
                "required": bool(required),
                "default_value": attr.default_value,
                "config": cfg,
                "choices": cfg.get("choices", []),
                "can_edit": can_edit,
                "sort_order": link.sort_order,
            }
        )
    return configs


def get_ticket_attribute_map(db: Session, ticket: Ticket) -> Dict[str, Any]:
    """Собирает значения EAV-атрибутов заявки в словарь {code: typed_value}."""
    values_map: Dict[str, Any] = {}
    rows = (
        db.query(TicketAttributeValue)
        .filter(TicketAttributeValue.ticket_id == ticket.id)
        .all()
    )
    for row in rows:
        attr = row.attribute
        if not attr:
            continue
        ftype = attr.field_type
        if ftype in ("text", "textarea", "select"):
            values_map[attr.code] = row.value_text
        elif ftype == "number":
            if row.value_number is not None and row.value_number.is_integer():
                values_map[attr.code] = int(row.value_number)
            else:
                values_map[attr.code] = row.value_number
        elif ftype == "checkbox":
            values_map[attr.code] = bool(row.value_bool)
        elif ftype == "date":
            values_map[attr.code] = row.value_date.strftime("%Y-%m-%d") if row.value_date else ""
        elif ftype == "user":
            values_map[attr.code] = row.value_user_id
        elif ftype == "file":
            values_map[attr.code] = row.file_ref
    return values_map


def _clear_value_columns(row: TicketAttributeValue) -> None:
    row.value_text = None
    row.value_number = None
    row.value_bool = None
    row.value_date = None
    row.value_user_id = None
    row.value_file_id = None


async def save_ticket_attributes(
    db: Session,
    ticket: Ticket,
    form_data: Any,
    user: User,
    user_role: str,
    is_create: bool = False,
    allowed_codes: Optional[set] = None,
) -> Tuple[bool, List[str], List[str]]:
    """Валидирует и сохраняет значения кастомных EAV-полей из формы (включая файлы).

    Возвращает (ok, errors, changed_labels).
    """
    configs = get_type_field_configs(db, ticket.ticket_type_id, user_role)
    existing_rows = {
        r.attribute_id: r
        for r in db.query(TicketAttributeValue)
        .filter(TicketAttributeValue.ticket_id == ticket.id)
        .all()
    }

    errors: List[str] = []
    changed_labels: List[str] = []
    pending_updates: List[Tuple[Dict[str, Any], Any]] = []

    for cfg in configs:
        if not cfg["can_edit"]:
            continue
        if allowed_codes is not None and cfg["code"] not in allowed_codes:
            continue

        field_name = f"attr_{cfg['code']}"
        ftype = cfg["field_type"]
        required = cfg["required"]
        label = cfg["label"]

        if ftype == "checkbox":
            raw_val = form_data.get(field_name)
            parsed_val: Any = raw_val in ("on", "true", "1", "yes", True)
            if required and not parsed_val:
                errors.append(f"Поле «{label}» обязательно для отметки.")
                continue
            pending_updates.append((cfg, parsed_val))

        elif ftype == "file":
            upload = form_data.get(field_name)
            has_new_file = isinstance(upload, UploadFile) or (
                upload is not None and hasattr(upload, "filename") and hasattr(upload, "read")
            )
            if has_new_file and getattr(upload, "filename", ""):
                ext = os.path.splitext(os.path.basename(upload.filename))[1].lower()
                if ext not in ALLOWED_UPLOAD_EXTS:
                    errors.append(f"Недопустимый формат файла в поле «{label}».")
                    continue
                content = await upload.read()
                if len(content) > 10 * 1024 * 1024:
                    errors.append(f"Файл в поле «{label}» превышает 10 МБ.")
                    continue
                if not is_valid_file_magic(ext, content):
                    errors.append(f"Содержимое файла в поле «{label}» не соответствует расширению.")
                    continue
                pending_updates.append((cfg, ("__new_file__", upload.filename, upload.content_type, content)))
            else:
                existing_row = existing_rows.get(cfg["attribute_id"])
                if required and (not existing_row or not existing_row.value_file_id):
                    errors.append(f"Поле «{label}» обязательно: прикрепите файл.")
                    continue

        elif ftype == "number":
            raw_str = str(form_data.get(field_name) or "").strip()
            if not raw_str:
                if required:
                    errors.append(f"Поле «{label}» обязательно для заполнения.")
                    continue
                pending_updates.append((cfg, None))
            else:
                try:
                    num = float(raw_str.replace(",", "."))
                except ValueError:
                    errors.append(f"Поле «{label}» должно быть числом.")
                    continue
                min_v = cfg["config"].get("min")
                max_v = cfg["config"].get("max")
                if min_v is not None and num < float(min_v):
                    errors.append(f"Поле «{label}» не может быть меньше {min_v}.")
                    continue
                if max_v is not None and num > float(max_v):
                    errors.append(f"Поле «{label}» не может быть больше {max_v}.")
                    continue
                pending_updates.append((cfg, num))

        elif ftype == "date":
            raw_str = str(form_data.get(field_name) or "").strip()
            if not raw_str:
                if required:
                    errors.append(f"Поле «{label}» обязательно для заполнения.")
                    continue
                pending_updates.append((cfg, None))
            else:
                try:
                    dt = datetime.strptime(raw_str, "%Y-%m-%d")
                except ValueError:
                    errors.append(f"Поле «{label}» имеет неверный формат даты.")
                    continue
                pending_updates.append((cfg, dt))

        elif ftype == "user":
            raw_str = str(form_data.get(field_name) or "").strip()
            if not raw_str:
                if required:
                    errors.append(f"Поле «{label}» обязательно: выберите пользователя.")
                    continue
                pending_updates.append((cfg, None))
            else:
                try:
                    uid = int(raw_str)
                except ValueError:
                    errors.append(f"Некорректный пользователь в поле «{label}».")
                    continue
                if not db.get(User, uid):
                    errors.append(f"Выбранный пользователь для поля «{label}» не найден.")
                    continue
                pending_updates.append((cfg, uid))

        elif ftype == "select":
            raw_str = str(form_data.get(field_name) or "").strip()
            if not raw_str:
                if required:
                    errors.append(f"Поле «{label}» обязательно: выберите значение.")
                    continue
                pending_updates.append((cfg, None))
            else:
                choices = [str(c) for c in (cfg.get("choices") or [])]
                if choices and raw_str not in choices:
                    errors.append(f"Недопустимое значение в поле «{label}».")
                    continue
                pending_updates.append((cfg, raw_str))

        else:  # text, textarea
            raw_str = str(form_data.get(field_name) or "").strip()
            if not raw_str:
                if required:
                    errors.append(f"Поле «{label}» обязательно для заполнения.")
                    continue
                pending_updates.append((cfg, None))
            else:
                pattern = cfg["config"].get("regex")
                if pattern and not re.match(pattern, raw_str):
                    errors.append(f"Поле «{label}» не соответствует формату.")
                    continue
                pending_updates.append((cfg, raw_str))

    if errors:
        return False, errors, []

    os.makedirs(UPLOADS_DIR, exist_ok=True)
    for cfg, val in pending_updates:
        attr_id = cfg["attribute_id"]
        ftype = cfg["field_type"]
        row = existing_rows.get(attr_id)
        if row is None:
            row = TicketAttributeValue(ticket_id=ticket.id, attribute_id=attr_id)
            db.add(row)
            existing_rows[attr_id] = row

        old_repr = (
            row.value_text,
            row.value_number,
            row.value_bool,
            row.value_date,
            row.value_user_id,
            row.value_file_id,
        )
        _clear_value_columns(row)

        if ftype == "checkbox":
            row.value_bool = bool(val)
        elif ftype == "number":
            row.value_number = val
        elif ftype == "date":
            row.value_date = val
        elif ftype == "user":
            row.value_user_id = val
        elif ftype == "file" and isinstance(val, tuple) and val[0] == "__new_file__":
            _, orig_name, content_type, content = val
            safe_ext = os.path.splitext(os.path.basename(orig_name))[1][:16]
            storage_name = f"{uuid.uuid4().hex}{safe_ext}"
            with open(os.path.join(UPLOADS_DIR, storage_name), "wb") as f:
                f.write(content)
            attachment = TicketAttachment(
                ticket_id=ticket.id,
                uploaded_by_id=user.id,
                original_filename=os.path.basename(orig_name)[:255],
                storage_filename=storage_name,
                content_type=content_type,
                size_bytes=len(content),
            )
            db.add(attachment)
            db.flush()
            row.value_file_id = attachment.id
        else:
            row.value_text = val

        new_repr = (
            row.value_text,
            row.value_number,
            row.value_bool,
            row.value_date,
            row.value_user_id,
            row.value_file_id,
        )
        if not is_create and old_repr != new_repr:
            changed_labels.append(cfg["label"])

    return True, [], changed_labels


def get_entity_field_configs(db: Session, entity_kind: str) -> List[Dict[str, Any]]:
    """Возвращает кастомные поля для Организации или Отдела."""
    attrs = (
        db.query(AttributeDefinition)
        .filter(
            AttributeDefinition.entity_kind == entity_kind,
            AttributeDefinition.is_active.is_(True),
        )
        .order_by(AttributeDefinition.id)
        .all()
    )
    configs: List[Dict[str, Any]] = []
    for attr in attrs:
        cfg = attr.config_json if isinstance(attr.config_json, dict) else {}
        configs.append(
            {
                "attribute_id": attr.id,
                "code": attr.code,
                "label": attr.label,
                "field_type": attr.field_type,
                "placeholder": attr.placeholder or "",
                "help_text": attr.help_text or "",
                "required": bool(attr.is_required),
                "default_value": attr.default_value,
                "config": cfg,
                "choices": cfg.get("choices", []),
                "can_edit": True,
                "sort_order": attr.id,
            }
        )
    return configs


def get_entity_attribute_map(db: Session, entity_kind: str, entity_id: int) -> Dict[str, Any]:
    """Собирает значения EAV-полей Организации или Отдела."""
    rows = (
        db.query(EntityAttributeValue)
        .filter(
            EntityAttributeValue.entity_kind == entity_kind,
            EntityAttributeValue.entity_id == entity_id,
        )
        .all()
    )
    res: Dict[str, Any] = {}
    for row in rows:
        attr = row.attribute
        if not attr:
            continue
        ft = attr.field_type
        if ft in ("text", "textarea", "select"):
            res[attr.code] = row.value_text
        elif ft == "number":
            res[attr.code] = (
                int(row.value_number)
                if row.value_number is not None and row.value_number.is_integer()
                else row.value_number
            )
        elif ft == "checkbox":
            res[attr.code] = bool(row.value_bool)
        elif ft == "date":
            res[attr.code] = row.value_date.strftime("%Y-%m-%d") if row.value_date else ""
        elif ft == "user":
            res[attr.code] = row.value_user_id
    return res


def save_entity_attributes(
    db: Session, entity_kind: str, entity_id: int, form_data: Any
) -> None:
    """Сохраняет значения EAV-полей Организации или Отдела."""
    configs = get_entity_field_configs(db, entity_kind)
    existing = {
        r.attribute_id: r
        for r in db.query(EntityAttributeValue)
        .filter(
            EntityAttributeValue.entity_kind == entity_kind,
            EntityAttributeValue.entity_id == entity_id,
        )
        .all()
    }
    for cfg in configs:
        attr_id = cfg["attribute_id"]
        ftype = cfg["field_type"]
        fname = f"attr_{cfg['code']}"
        row = existing.get(attr_id)
        if row is None:
            row = EntityAttributeValue(
                entity_kind=entity_kind, entity_id=entity_id, attribute_id=attr_id
            )
            db.add(row)
        row.value_text = None
        row.value_number = None
        row.value_bool = None
        row.value_date = None
        row.value_user_id = None

        if ftype == "checkbox":
            row.value_bool = form_data.get(fname) in ("on", "true", "1", "yes", True)
        elif ftype == "number":
            raw = str(form_data.get(fname) or "").strip()
            if raw:
                try:
                    row.value_number = float(raw.replace(",", "."))
                except ValueError:
                    pass
        elif ftype == "date":
            raw = str(form_data.get(fname) or "").strip()
            if raw:
                try:
                    row.value_date = datetime.strptime(raw, "%Y-%m-%d")
                except ValueError:
                    pass
        elif ftype == "user":
            raw = str(form_data.get(fname) or "").strip()
            if raw.isdigit():
                row.value_user_id = int(raw)
        else:
            raw = str(form_data.get(fname) or "").strip()
            row.value_text = raw or None
