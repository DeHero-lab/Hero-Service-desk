"""Сервис конфигурации модульных страниц (PageLayout) для Jinja2 и CSS Grid."""
from copy import deepcopy
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from models import PageLayout

AVAILABLE_WIDGETS: Dict[str, Dict[str, Any]] = {
    "ticket_detail": {
        "main_info": {
            "title": "Основная информация",
            "template": "widgets/main_info.html",
            "default_zone": "main",
            "icon": "bi-card-text",
        },
        "custom_attributes": {
            "title": "Дополнительные поля",
            "template": "widgets/custom_attributes.html",
            "default_zone": "main",
            "icon": "bi-ui-checks-grid",
        },
        "comments_chat": {
            "title": "Переписка и заметки",
            "template": "widgets/comments_chat.html",
            "default_zone": "main",
            "icon": "bi-chat-dots",
        },
        "history_log": {
            "title": "История изменений",
            "template": "widgets/history_log.html",
            "default_zone": "main",
            "icon": "bi-clock-history",
        },
        "metadata_sidebar": {
            "title": "Управление и метаданные",
            "template": "widgets/metadata_sidebar.html",
            "default_zone": "sidebar",
            "icon": "bi-sliders",
        },
        "related_tickets": {
            "title": "Связанные задачи",
            "template": "widgets/related_tickets.html",
            "default_zone": "sidebar",
            "icon": "bi-diagram-3",
        },
    },
    "ticket_create": {
        "create_core": {
            "title": "Основные реквизиты заявки",
            "template": "widgets/create_core.html",
            "default_zone": "main",
            "icon": "bi-pencil-square",
        },
        "create_attributes": {
            "title": "Дополнительные атрибуты типа",
            "template": "widgets/create_attributes.html",
            "default_zone": "main",
            "icon": "bi-list-check",
        },
        "create_tips": {
            "title": "Памятка по заполнению",
            "template": "widgets/create_tips.html",
            "default_zone": "sidebar",
            "icon": "bi-lightbulb",
        },
    },
    "organization_detail": {
        "org_info": {
            "title": "Реквизиты и фото организации",
            "template": "widgets/org_info.html",
            "default_zone": "sidebar",
            "icon": "bi-building",
        },
        "org_custom_attributes": {
            "title": "Дополнительные поля организации",
            "template": "widgets/org_custom_attributes.html",
            "default_zone": "main",
            "icon": "bi-ui-checks-grid",
        },
        "org_employees": {
            "title": "Сотрудники организации",
            "template": "widgets/org_employees.html",
            "default_zone": "sidebar",
            "icon": "bi-people",
        },
        "org_tickets": {
            "title": "Реестр заявок организации",
            "template": "widgets/org_tickets.html",
            "default_zone": "main",
            "icon": "bi-ticket-detailed",
        },
    },
    "department_detail": {
        "dept_info": {
            "title": "Профиль и фото отдела",
            "template": "widgets/dept_info.html",
            "default_zone": "sidebar",
            "icon": "bi-diagram-3",
        },
        "dept_custom_attributes": {
            "title": "Дополнительные поля отдела",
            "template": "widgets/dept_custom_attributes.html",
            "default_zone": "main",
            "icon": "bi-ui-checks-grid",
        },
        "dept_employees": {
            "title": "Сотрудники отдела",
            "template": "widgets/dept_employees.html",
            "default_zone": "sidebar",
            "icon": "bi-people",
        },
        "dept_tickets": {
            "title": "Заявки, назначенные на отдел",
            "template": "widgets/dept_tickets.html",
            "default_zone": "main",
            "icon": "bi-inboxes",
        },
    },
}

GRID_PRESETS: Dict[str, Dict[str, str]] = {
    "2-col": {
        "label": "2 колонки (основная слева + сайдбар справа)",
        "class": "sd-grid-2col",
    },
    "2-col-left-sidebar": {
        "label": "2 колонки (сайдбар слева + основная справа)",
        "class": "sd-grid-2col-left",
    },
    "1-col": {
        "label": "1 колонка (все блоки друг под другом)",
        "class": "sd-grid-1col",
    },
}

DEFAULT_DETAIL_LAYOUT: Dict[str, Any] = {
    "grid": {"preset": "2-col", "columns": "minmax(0, 2fr) minmax(300px, 1fr)", "gap": "1.25rem"},
    "blocks": [
        {"id": "main_info", "zone": "main", "order": 10, "visible": True, "roles": ["client", "operator", "admin"], "title": "Основная информация"},
        {"id": "custom_attributes", "zone": "main", "order": 20, "visible": True, "roles": ["client", "operator", "admin"], "title": "Дополнительные параметры"},
        {"id": "comments_chat", "zone": "main", "order": 30, "visible": True, "roles": ["client", "operator", "admin"], "title": "Переписка"},
        {"id": "history_log", "zone": "main", "order": 40, "visible": True, "roles": ["operator", "admin"], "title": "История изменений"},
        {"id": "metadata_sidebar", "zone": "sidebar", "order": 10, "visible": True, "roles": ["client", "operator", "admin"], "title": "Метаданные и управление"},
        {"id": "related_tickets", "zone": "sidebar", "order": 20, "visible": True, "roles": ["operator", "admin"], "title": "Связанные задачи"},
    ],
}

DEFAULT_CREATE_LAYOUT: Dict[str, Any] = {
    "grid": {"preset": "2-col", "columns": "minmax(0, 2fr) minmax(260px, 1fr)", "gap": "1.25rem"},
    "blocks": [
        {"id": "create_core", "zone": "main", "order": 10, "visible": True, "roles": ["client", "operator", "admin"], "title": "Описание проблемы"},
        {"id": "create_attributes", "zone": "main", "order": 20, "visible": True, "roles": ["client", "operator", "admin"], "title": "Дополнительные параметры"},
        {"id": "create_tips", "zone": "sidebar", "order": 10, "visible": True, "roles": ["client", "operator", "admin"], "title": "Как ускорить решение"},
    ],
}

DEFAULT_ORG_LAYOUT: Dict[str, Any] = {
    "grid": {"preset": "2-col-left-sidebar", "columns": "minmax(300px, 1fr) minmax(0, 2fr)", "gap": "1.25rem"},
    "blocks": [
        {"id": "org_info", "zone": "sidebar", "order": 10, "visible": True, "title": "Реквизиты и фото"},
        {"id": "org_employees", "zone": "sidebar", "order": 20, "visible": True, "title": "Сотрудники компании"},
        {"id": "org_custom_attributes", "zone": "main", "order": 10, "visible": True, "title": "Дополнительные поля"},
        {"id": "org_tickets", "zone": "main", "order": 20, "visible": True, "title": "Реестр заявок компании"},
    ],
}

DEFAULT_DEPT_LAYOUT: Dict[str, Any] = {
    "grid": {"preset": "2-col-left-sidebar", "columns": "minmax(300px, 1fr) minmax(0, 2fr)", "gap": "1.25rem"},
    "blocks": [
        {"id": "dept_info", "zone": "sidebar", "order": 10, "visible": True, "title": "Профиль и фото отдела"},
        {"id": "dept_employees", "zone": "sidebar", "order": 20, "visible": True, "title": "Сотрудники отдела"},
        {"id": "dept_custom_attributes", "zone": "main", "order": 10, "visible": True, "title": "Дополнительные поля"},
        {"id": "dept_tickets", "zone": "main", "order": 20, "visible": True, "title": "Заявки на отдел"},
    ],
}


def resolve_page_layout(
    db: Session,
    page_kind: str,
    ticket_type_id: Optional[int],
    user_role: str,
) -> Dict[str, Any]:
    """Подбирает наиболее специфичный активный макет и раскладывает блоки по зонам CSS Grid."""
    candidates = (
        db.query(PageLayout)
        .filter(PageLayout.page_kind == page_kind, PageLayout.is_active.is_(True))
        .all()
    )

    def score(layout: PageLayout) -> int:
        if layout.ticket_type_id is not None and layout.ticket_type_id != ticket_type_id:
            return -1
        if layout.role is not None and layout.role != user_role:
            return -1
        pts = 1
        if layout.ticket_type_id == ticket_type_id and ticket_type_id is not None:
            pts += 10
        if layout.role == user_role:
            pts += 5
        return pts

    best: Optional[PageLayout] = None
    best_score = -1
    for item in candidates:
        s = score(item)
        if s > best_score:
            best_score = s
            best = item

    defaults_map = {
        "ticket_detail": DEFAULT_DETAIL_LAYOUT,
        "ticket_create": DEFAULT_CREATE_LAYOUT,
        "organization_detail": DEFAULT_ORG_LAYOUT,
        "department_detail": DEFAULT_DEPT_LAYOUT,
    }
    raw_schema = (
        deepcopy(best.layout_json)
        if best and isinstance(best.layout_json, dict)
        else deepcopy(defaults_map.get(page_kind, DEFAULT_DETAIL_LAYOUT))
    )

    grid = raw_schema.get("grid") or {}
    preset = grid.get("preset", "2-col")
    preset_info = GRID_PRESETS.get(preset, GRID_PRESETS["2-col"])
    grid_columns = grid.get("columns") or "minmax(0, 2fr) minmax(300px, 1fr)"
    grid_gap = grid.get("gap") or "1.25rem"

    registry = AVAILABLE_WIDGETS.get(page_kind, {})
    zones: Dict[str, List[Dict[str, Any]]] = {"top": [], "main": [], "sidebar": [], "bottom": []}

    blocks = sorted(raw_schema.get("blocks", []), key=lambda b: int(b.get("order", 100)))
    for block in blocks:
        block_id = block.get("id")
        if block_id not in registry:
            continue
        if not block.get("visible", True):
            continue
        allowed_roles = block.get("roles")
        if allowed_roles and user_role not in allowed_roles:
            continue

        meta = registry[block_id]
        zone = block.get("zone") or meta["default_zone"]
        if zone not in zones:
            zone = "main"

        zones[zone].append(
            {
                "id": block_id,
                "zone": zone,
                "order": int(block.get("order", 100)),
                "title": block.get("title") or meta["title"],
                "template": meta["template"],
                "icon": meta["icon"],
                "options": block.get("options") or {},
            }
        )

    return {
        "layout_id": best.id if best else None,
        "layout_name": best.name if best else "Стандартный макет",
        "preset": preset,
        "preset_class": preset_info["class"],
        "columns": grid_columns,
        "gap": grid_gap,
        "zones": zones,
    }

