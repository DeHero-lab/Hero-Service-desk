"""Low-Code конструктор: управление типами заявок, EAV-полями, Workflow, правилами маршрутизации и макетами страниц."""
from datetime import datetime
import json
import os
import re
from typing import Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from database import get_db
from models import (
    ATTRIBUTE_TYPES,
    PRIORITIES,
    PRIORITY_LABELS,
    ROLE_LABELS,
    ROLES,
    AccessPolicyRule,
    AttributeDefinition,
    Department,
    GraphDefinition,
    GraphVersion,
    PageLayout,
    RoleDefinition,
    RoutingRule,
    SlaRule,
    Ticket,
    TicketType,
    TicketTypeAttribute,
    User,
    Workflow,
    WorkflowStatus,
    WorkflowTransition,
)
from security import get_current_user
from services.graph_engine import get_user_permissions_bundle
from services.layout import (
    AVAILABLE_WIDGETS,
    DEFAULT_CREATE_LAYOUT,
    DEFAULT_DEPT_LAYOUT,
    DEFAULT_DETAIL_LAYOUT,
    DEFAULT_ORG_LAYOUT,
    GRID_PRESETS,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

SYSTEM_PERMISSION_GROUPS = [
    {
        "title": "Разделы и меню навигации",
        "kind": "action",
        "items": [
            ("nav.dashboard", "Панель управления (Дашборд)"),
            ("nav.tickets", "Реестр заявок"),
            ("nav.ticket_create", "Страница создания заявки"),
            ("nav.organizations", "Организации и отделы"),
            ("nav.users", "Пользователи и роли"),
            ("nav.builder", "Конструктор Low-Code"),
        ],
    },
    {
        "title": "Кнопки и действия в системе",
        "kind": "action",
        "items": [
            ("action.ticket_create", "Кнопка «Создать заявку»"),
            ("action.ticket_delete", "Кнопка «Удалить заявку»"),
            ("action.ticket_comment_public", "Отправка публичных комментариев"),
            ("action.ticket_comment_internal", "Добавление внутренних заметок"),
            ("action.ticket_transition", "Кнопки переходов между статусами"),
            ("action.ticket_assign", "Назначение / снятие исполнителя"),
            ("action.ticket_change_priority", "Изменение приоритета заявки"),
            ("action.ticket_change_dept", "Перевод заявки в другой отдел"),
            ("action.ticket_relations", "Добавление / удаление связанных задач"),
            ("action.filter_save", "Сохранение и удаление фильтров в реестре"),
            ("action.org_edit", "Редактирование карточек организаций"),
            ("action.dept_edit", "Редактирование карточек отделов"),
        ],
    },
    {
        "title": "Системные поля и переменные заявки",
        "kind": "attribute",
        "items": [
            ("sys.title", "Тема заявки"),
            ("sys.description", "Описание проблемы"),
            ("sys.priority", "Приоритет"),
            ("sys.department", "Отдел"),
            ("sys.assignee", "Исполнитель"),
            ("sys.status", "Текущий статус"),
        ],
    },
]

router = APIRouter(prefix="/admin/builder", tags=["builder"])


def _need_admin(user: Optional[User]) -> User:
    if user is None:
        raise HTTPException(status_code=307, headers={"Location": "/login"})
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Доступно только администратору")
    return user


def _flash(tab: str, msg: str, type_: str = "success") -> RedirectResponse:
    return RedirectResponse(
        f"/admin/builder?tab={tab}&msg={quote(msg)}&type={type_}",
        status_code=303,
    )


def _slugify(value: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", value.strip().lower()).strip("_")
    return cleaned[:50] or fallback


@router.get("")
def builder_home(
    request: Request,
    tab: str = "types",
    graph_id: Optional[int] = None,
    wf_type_id: Optional[str] = None,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = _need_admin(user)
    workflows = db.query(Workflow).order_by(Workflow.id).all()
    ticket_types = db.query(TicketType).order_by(TicketType.sort_order, TicketType.id).all()
    attributes = db.query(AttributeDefinition).order_by(AttributeDefinition.id).all()
    departments = db.query(Department).order_by(Department.name).all()
    routing_rules = (
        db.query(RoutingRule).order_by(RoutingRule.priority_order, RoutingRule.id).all()
    )
    layouts = db.query(PageLayout).order_by(PageLayout.page_kind, PageLayout.id).all()
    sla_rules = db.query(SlaRule).order_by(SlaRule.resolution_hours).all()
    staff_users = db.query(User).filter(User.role.in_(("operator", "admin"))).all()
    all_users = db.query(User).order_by(User.full_name).all()
    graphs = db.query(GraphDefinition).order_by(GraphDefinition.id).all()
    active_graph = None
    active_graph_version = None
    if graphs:
        active_graph = next((g for g in graphs if g.id == graph_id), None) or graphs[0]
        active_graph_version = (
            db.query(GraphVersion)
            .filter(GraphVersion.graph_id == active_graph.id)
            .order_by(GraphVersion.version_number.desc())
            .first()
        )
    access_rules = db.query(AccessPolicyRule).order_by(AccessPolicyRule.id.desc()).all()
    all_statuses = db.query(WorkflowStatus).order_by(WorkflowStatus.workflow_id, WorkflowStatus.sort_order).all()
    role_defs = db.query(RoleDefinition).order_by(RoleDefinition.id).all()
    sel_wf_type_id = int(wf_type_id) if (wf_type_id and wf_type_id.isdigit()) else None
    wf_graphs = [g for g in graphs if g.graph_kind == "workflow"]
    wf_graph = next((g for g in wf_graphs if g.ticket_type_id == sel_wf_type_id), None)
    if wf_graph is None and sel_wf_type_id is None:
        wf_graph = next((g for g in wf_graphs if g.ticket_type_id is None), None)
    wf_graph_version = (
        db.query(GraphVersion)
        .filter(GraphVersion.graph_id == wf_graph.id)
        .order_by(GraphVersion.version_number.desc())
        .first()
        if wf_graph
        else None
    )
    positions = sorted({u.position.strip() for u in all_users if u.position and u.position.strip()})

    target_labels = {}
    for pk, widgets in AVAILABLE_WIDGETS.items():
        for wk, wm in widgets.items():
            target_labels[wk] = wm["title"]
    for a in attributes:
        target_labels[f"attr.{a.code}"] = a.label
    dept_names = {str(d.id): d.name for d in departments}
    user_names = {str(u.id): u.full_name for u in all_users}
    status_names = {st.code: st.name for st in all_statuses}
    type_names = {tt.code: tt.name for tt in ticket_types}

    # Матрица прав для быстрого отображения и редактирования всех ролей, должностей и сотрудников
    matrix_widgets = [
        {"code": wk, "title": wm["title"]}
        for wk, wm in AVAILABLE_WIDGETS.get("ticket_detail", {}).items()
    ]
    matrix_rules_map = {}
    for r in access_rules:
        if r.workflow_status_id is None and r.ticket_type_id is None:
            matrix_rules_map[(r.subject_type, r.subject_value, r.target_kind, r.target_code)] = r.access_level

    attr_options_map = {}
    for a in attributes:
        if a.entity_kind == "ticket":
            cfg = a.config_json if isinstance(a.config_json, dict) else {}
            attr_options_map[f"attr.{a.code}"] = {
                "field_type": a.field_type,
                "choices": cfg.get("choices", []),
            }

    return templates.TemplateResponse(
        "admin_builder.html",
        {
            "request": request,
            "user": user,
            "perms": get_user_permissions_bundle(db, user),
            "active": "builder",
            "tab": tab,
            "workflows": workflows,
            "ticket_types": ticket_types,
            "attributes": attributes,
            "attribute_types": ATTRIBUTE_TYPES,
            "departments": departments,
            "routing_rules": routing_rules,
            "layouts": layouts,
            "sla_rules": sla_rules,
            "staff_users": staff_users,
            "all_users": all_users,
            "graphs": graphs,
            "active_graph": active_graph,
            "active_graph_version": active_graph_version,
            "access_rules": access_rules,
            "all_statuses": all_statuses,
            "role_defs": role_defs,
            "wf_graph": wf_graph,
            "wf_graph_version": wf_graph_version,
            "sel_wf_type_id": sel_wf_type_id,
            "positions": positions,
            "target_labels": target_labels,
            "dept_names": dept_names,
            "user_names": user_names,
            "status_names": status_names,
            "type_names": type_names,
            "matrix_widgets": matrix_widgets,
            "matrix_rules_map": matrix_rules_map,
            "attr_options_map": attr_options_map,
            "priorities": PRIORITIES,
            "priority_labels": PRIORITY_LABELS,
            "roles": ROLES,
            "role_labels": ROLE_LABELS,
            "grid_presets": GRID_PRESETS,
            "available_widgets": AVAILABLE_WIDGETS,
            "default_detail_json": json.dumps(DEFAULT_DETAIL_LAYOUT, ensure_ascii=False, indent=2),
            "default_create_json": json.dumps(DEFAULT_CREATE_LAYOUT, ensure_ascii=False, indent=2),
            "layout_defaults_map": {
                "ticket_detail": DEFAULT_DETAIL_LAYOUT,
                "ticket_create": DEFAULT_CREATE_LAYOUT,
                "organization_detail": DEFAULT_ORG_LAYOUT,
                "department_detail": DEFAULT_DEPT_LAYOUT,
            },
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "success"),
        },
    )


# --- Типы заявок ---


@router.post("/types/create")
def create_ticket_type(
    name: str = Form(...),
    code: str = Form(""),
    description: str = Form(""),
    icon: str = Form("bi-ticket-detailed"),
    default_priority: str = Form("medium"),
    workflow_id: int = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    code_val = _slugify(code or name, "type")
    if db.query(TicketType).filter_by(code=code_val).first():
        return _flash("types", f"Тип с кодом «{code_val}» уже существует", "danger")
    db.add(
        TicketType(
            code=code_val,
            name=name.strip(),
            description=description.strip() or None,
            icon=icon.strip() or "bi-ticket-detailed",
            default_priority=default_priority if default_priority in PRIORITIES else "medium",
            workflow_id=workflow_id,
        )
    )
    db.commit()
    return _flash("types", f"Тип заявки «{name.strip()}» создан")


@router.post("/types/{type_id}/attach-attr")
def attach_attr_to_type(
    type_id: int,
    attribute_id: int = Form(...),
    is_required: str = Form(""),
    sort_order: int = Form(10),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    existing = (
        db.query(TicketTypeAttribute)
        .filter_by(ticket_type_id=type_id, attribute_id=attribute_id)
        .first()
    )
    req_override = True if is_required == "1" else None
    if existing:
        existing.is_required_override = req_override
        existing.sort_order = sort_order
    else:
        db.add(
            TicketTypeAttribute(
                ticket_type_id=type_id,
                attribute_id=attribute_id,
                is_required_override=req_override,
                sort_order=sort_order,
            )
        )
    db.commit()
    return _flash("types", "Поле привязано к типу заявки")


@router.post("/types/detach-attr/{link_id}")
def detach_attr_from_type(
    link_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    link = db.get(TicketTypeAttribute, link_id)
    if link:
        db.delete(link)
        db.commit()
    return _flash("types", "Поле отвязано от типа заявки")


# --- Динамические атрибуты (EAV) ---


@router.post("/attributes/create")
def create_attribute(
    label: str = Form(...),
    code: str = Form(""),
    entity_kind: str = Form("ticket"),
    field_type: str = Form("text"),
    placeholder: str = Form(""),
    help_text: str = Form(""),
    choices: str = Form(""),
    is_required: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    code_val = _slugify(code or label, "field")
    if db.query(AttributeDefinition).filter_by(code=code_val).first():
        return _flash("attributes", f"Поле с кодом «{code_val}» уже существует", "danger")

    cfg = {}
    if field_type == "select" and choices.strip():
        cfg["choices"] = [c.strip() for c in choices.split(",") if c.strip()]

    ek = entity_kind if entity_kind in ("ticket", "organization", "department") else "ticket"
    db.add(
        AttributeDefinition(
            entity_kind=ek,
            code=code_val,
            label=label.strip(),
            field_type=field_type,
            placeholder=placeholder.strip() or None,
            help_text=help_text.strip() or None,
            is_required=(is_required == "1"),
            config_json=cfg,
        )
    )
    db.commit()
    return _flash("attributes", f"Поле «{label.strip()}» ({code_val}) создано без миграций БД")


@router.post("/attributes/{attr_id}/delete")
def delete_attribute(
    attr_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    attr = db.get(AttributeDefinition, attr_id)
    if attr:
        db.delete(attr)
        db.commit()
    return _flash("attributes", "Атрибут удалён")


# --- Workflow (статусы, переходы, правила маршрутизации) ---


@router.post("/workflow/status/create")
def create_workflow_status(
    workflow_id: int = Form(...),
    name: str = Form(...),
    code: str = Form(""),
    badge_class: str = Form("bg-secondary-subtle text-secondary"),
    is_resolved_state: str = Form(""),
    is_closed_state: str = Form(""),
    sort_order: int = Form(50),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    code_val = _slugify(code or name, "status")
    exists = (
        db.query(WorkflowStatus)
        .filter_by(workflow_id=workflow_id, code=code_val)
        .first()
    )
    if exists:
        return _flash("workflow", f"Статус «{code_val}» уже есть в этом Workflow", "danger")
    db.add(
        WorkflowStatus(
            workflow_id=workflow_id,
            code=code_val,
            name=name.strip(),
            badge_class=badge_class.strip() or "bg-secondary-subtle text-secondary",
            is_resolved_state=(is_resolved_state == "1"),
            is_closed_state=(is_closed_state == "1"),
            sort_order=sort_order,
        )
    )
    db.commit()
    return _flash("workflow", f"Статус «{name.strip()}» добавлен")


@router.post("/workflow/status/{status_id}/update")
def update_workflow_status(
    status_id: int,
    name: str = Form(...),
    badge_class: str = Form("bg-secondary-subtle text-secondary"),
    is_initial: str = Form(""),
    is_resolved_state: str = Form(""),
    is_closed_state: str = Form(""),
    sort_order: int = Form(50),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    st = db.get(WorkflowStatus, status_id)
    if not st:
        return _flash("workflow", "Статус не найден", "danger")
    st.name = name.strip()
    st.badge_class = badge_class.strip() or "bg-secondary-subtle text-secondary"
    if is_initial == "1":
        db.query(WorkflowStatus).filter(WorkflowStatus.workflow_id == st.workflow_id).update(
            {"is_initial": False}, synchronize_session=False
        )
    st.is_initial = is_initial == "1"
    st.is_resolved_state = is_resolved_state == "1"
    st.is_closed_state = is_closed_state == "1"
    st.sort_order = sort_order
    db.commit()
    return _flash("workflow", f"Статус «{st.name}» обновлён")


@router.post("/workflow/status/{status_id}/delete")
def delete_workflow_status(
    status_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    st = db.get(WorkflowStatus, status_id)
    if not st:
        return _flash("workflow", "Статус не найден", "danger")
    used = db.query(Ticket).filter(Ticket.status_id == st.id).count()
    if used > 0:
        return _flash("workflow", f"Статус «{st.name}» используется в {used} заявках и не может быть удалён", "danger")
    db.delete(st)
    db.commit()
    return _flash("workflow", f"Статус «{st.name}» удалён")


@router.post("/workflow/transition/create")
def create_workflow_transition(
    workflow_id: int = Form(...),
    from_status_id: int = Form(...),
    to_status_id: int = Form(...),
    name: str = Form(...),
    button_style: str = Form("btn-outline-primary"),
    allowed_roles: str = Form("operator,admin"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    roles_list = [r.strip() for r in allowed_roles.split(",") if r.strip()]
    db.add(
        WorkflowTransition(
            workflow_id=workflow_id,
            from_status_id=from_status_id,
            to_status_id=to_status_id,
            name=name.strip(),
            button_style=button_style.strip() or "btn-outline-primary",
            allowed_roles_json=roles_list,
        )
    )
    db.commit()
    return _flash("workflow", f"Переход «{name.strip()}» добавлен")


@router.post("/workflow/transition/{transition_id}/update")
def update_workflow_transition(
    transition_id: int,
    from_status_id: int = Form(...),
    to_status_id: int = Form(...),
    name: str = Form(...),
    button_style: str = Form("btn-outline-primary"),
    allowed_roles: str = Form("operator,admin"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    tr = db.get(WorkflowTransition, transition_id)
    if not tr:
        return _flash("workflow", "Переход не найден", "danger")
    tr.from_status_id = from_status_id
    tr.to_status_id = to_status_id
    tr.name = name.strip()
    tr.button_style = button_style.strip() or "btn-outline-primary"
    tr.allowed_roles_json = [r.strip() for r in allowed_roles.split(",") if r.strip()]
    db.commit()
    return _flash("workflow", f"Переход «{tr.name}» обновлён")


@router.post("/workflow/transition/{transition_id}/delete")
def delete_workflow_transition(
    transition_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    tr = db.get(WorkflowTransition, transition_id)
    if tr:
        db.delete(tr)
        db.commit()
    return _flash("workflow", "Переход удалён")


@router.post("/routing/create")
def create_routing_rule(
    name: str = Form(...),
    ticket_type_id: str = Form(""),
    trigger_event: str = Form("on_create"),
    priority_order: int = Form(10),
    cond_field: str = Form(...),
    cond_op: str = Form("eq"),
    cond_value: str = Form(""),
    set_department_id: str = Form(""),
    set_assignee_id: str = Form(""),
    set_priority: str = Form(""),
    set_status_code: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    actions = {}
    if set_department_id.isdigit():
        actions["set_department_id"] = int(set_department_id)
    if set_assignee_id.isdigit():
        actions["set_assignee_id"] = int(set_assignee_id)
    if set_priority in PRIORITIES:
        actions["set_priority"] = set_priority
    if set_status_code.strip():
        actions["set_status_code"] = set_status_code.strip()

    if not actions:
        return _flash("workflow", "Укажите хотя бы одно действие для правила маршрутизации", "danger")

    db.add(
        RoutingRule(
            name=name.strip(),
            ticket_type_id=int(ticket_type_id) if ticket_type_id.isdigit() else None,
            trigger_event=trigger_event,
            priority_order=priority_order,
            conditions_json={
                "logic": "AND",
                "rules": [{"field": cond_field.strip(), "op": cond_op, "value": cond_value.strip()}],
            },
            actions_json=actions,
        )
    )
    db.commit()
    return _flash("workflow", f"Правило маршрутизации «{name.strip()}» создано")


@router.post("/routing/{rule_id}/delete")
def delete_routing_rule(
    rule_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    rule = db.get(RoutingRule, rule_id)
    if rule:
        db.delete(rule)
        db.commit()
    return _flash("workflow", "Правило маршрутизации удалено")


# --- Конструктор макетов (PageLayout) ---


@router.post("/layouts/save")
def save_page_layout(
    layout_id: str = Form(""),
    name: str = Form(...),
    page_kind: str = Form("ticket_detail"),
    ticket_type_id: str = Form(""),
    role: str = Form(""),
    preset: str = Form("2-col"),
    layout_json_text: str = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    try:
        parsed = json.loads(layout_json_text)
        if not isinstance(parsed, dict) or "blocks" not in parsed:
            raise ValueError("JSON должен содержать ключ blocks")
    except Exception as exc:
        return _flash("layouts", f"Ошибка в JSON-схеме макета: {exc}", "danger")

    parsed.setdefault("grid", {})
    parsed["grid"]["preset"] = preset if preset in GRID_PRESETS else "2-col"

    tt_id = int(ticket_type_id) if ticket_type_id.isdigit() else None
    role_val = role.strip() if role.strip() in ROLES else None

    if layout_id.isdigit() and db.get(PageLayout, int(layout_id)):
        obj = db.get(PageLayout, int(layout_id))
        obj.name = name.strip()
        obj.page_kind = page_kind
        obj.ticket_type_id = tt_id
        obj.role = role_val
        obj.layout_json = parsed
    else:
        db.add(
            PageLayout(
                name=name.strip(),
                page_kind=page_kind,
                ticket_type_id=tt_id,
                role=role_val,
                is_active=True,
                layout_json=parsed,
            )
        )
    db.commit()
    _sync_layout_to_published_graph(db, page_kind, tt_id, parsed, user)
    return _flash("layouts", f"Макет «{name.strip()}» сохранён и синхронизирован с графом")


def _sync_layout_to_published_graph(
    db: Session, page_kind: str, tt_id: Optional[int], layout_json: dict, admin_user: User
) -> None:
    """Синхронизирует раскладку блоков из PageLayout в активный GraphVersion (устраняет дублирование)."""
    if page_kind not in ("ticket_detail", "ticket_create"):
        return
    graph = (
        db.query(GraphDefinition)
        .filter_by(graph_kind=page_kind, ticket_type_id=tt_id, is_active=True)
        .first()
    )
    if not graph:
        graph = GraphDefinition(
            code=f"{page_kind}_{tt_id or 'default'}_{int(datetime.utcnow().timestamp())}",
            name=f"Макет {page_kind}",
            graph_kind=page_kind,
            ticket_type_id=tt_id,
            is_active=True,
        )
        db.add(graph)
        db.flush()

    last_ver = (
        db.query(GraphVersion)
        .filter(GraphVersion.graph_id == graph.id)
        .order_by(GraphVersion.version_number.desc())
        .first()
    )
    existing_json = (last_ver.graph_json if last_ver and isinstance(last_ver.graph_json, dict) else {})
    # Сохраняем существующие узлы условий/полей и рёбра, обновляя виджеты и сетку
    kept_nodes = [n for n in (existing_json.get("nodes") or []) if n.get("type") != "widget"]
    old_widget_perms = {
        (n.get("data") or {}).get("widget_id"): n.get("permissions") or {}
        for n in (existing_json.get("nodes") or [])
        if n.get("type") == "widget"
    }

    new_widget_nodes = []
    for idx, blk in enumerate(layout_json.get("blocks") or []):
        if blk.get("visible") is False:
            continue
        wid = blk.get("id")
        z = blk.get("zone", "main")
        new_widget_nodes.append({
            "id": f"w_{wid}",
            "type": "widget",
            "x": 60 if z != "sidebar" else 380,
            "y": 50 + idx * 120,
            "data": {
                "widget_id": wid,
                "zone": z,
                "order": int(blk.get("order", (idx + 1) * 10)),
                "title": blk.get("title") or wid,
                "options": blk.get("options") or {},
            },
            "permissions": old_widget_perms.get(wid, {}),
        })

    merged_json = {
        "grid": layout_json.get("grid") or {},
        "nodes": new_widget_nodes + kept_nodes,
        "edges": existing_json.get("edges") or [],
    }
    db.query(GraphVersion).filter(
        GraphVersion.graph_id == graph.id, GraphVersion.status == "published"
    ).update({"status": "archived"}, synchronize_session=False)
    next_num = (last_ver.version_number + 1) if last_ver else 1
    db.add(
        GraphVersion(
            graph_id=graph.id,
            version_number=next_num,
            status="published",
            published_at=datetime.utcnow(),
            created_by_id=admin_user.id,
            graph_json=merged_json,
        )
    )
    db.commit()


@router.post("/sla/create")
def create_sla_rule(
    name: str = Form(...),
    priority: str = Form("medium"),
    ticket_type_id: str = Form(""),
    resolution_hours: int = Form(24),
    escalate_to_department_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    db.add(
        SlaRule(
            name=name.strip(),
            priority=priority if priority in PRIORITIES else "medium",
            ticket_type_id=int(ticket_type_id) if ticket_type_id.isdigit() else None,
            resolution_hours=max(1, resolution_hours),
            escalate_to_department_id=int(escalate_to_department_id) if escalate_to_department_id.isdigit() else None,
        )
    )
    db.commit()
    return _flash("sla", f"SLA-правило «{name.strip()}» добавлено")


@router.post("/sla/{sla_id}/update")
def update_sla_rule(
    sla_id: int,
    name: str = Form(...),
    priority: str = Form("medium"),
    ticket_type_id: str = Form(""),
    resolution_hours: int = Form(24),
    escalate_to_department_id: str = Form(""),
    is_active: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    rule = db.get(SlaRule, sla_id)
    if not rule:
        return _flash("sla", "SLA-правило не найдено", "danger")
    rule.name = name.strip()
    rule.priority = priority if priority in PRIORITIES else "medium"
    rule.ticket_type_id = int(ticket_type_id) if ticket_type_id.isdigit() else None
    rule.resolution_hours = max(1, resolution_hours)
    rule.escalate_to_department_id = int(escalate_to_department_id) if escalate_to_department_id.isdigit() else None
    rule.is_active = is_active == "1"
    db.commit()
    return _flash("sla", f"SLA-правило «{rule.name}» обновлено")


@router.post("/sla/check-now")
def check_sla_now(
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    from services.workflow import check_sla_escalations
    cnt = check_sla_escalations(db)
    return _flash("sla", f"Проверка завершена. Обнаружено просроченных заявок: {cnt}")


@router.post("/sla/{sla_id}/delete")
def delete_sla_rule(
    sla_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    rule = db.get(SlaRule, sla_id)
    if rule:
        db.delete(rule)
        db.commit()
    return _flash("sla", "SLA-правило удалено")


@router.post("/layouts/{layout_id}/delete")
def delete_page_layout(
    layout_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    obj = db.get(PageLayout, layout_id)
    if obj:
        db.delete(obj)
        db.commit()
    return _flash("layouts", "Макет удалён")


# --- Визуальный граф (GraphDefinition + GraphVersion) ---


@router.post("/graph/create")
def create_graph_definition(
    name: str = Form(...),
    graph_kind: str = Form("ticket_detail"),
    ticket_type_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    admin = _need_admin(user)
    code_val = _slugify(name, "graph")
    if db.query(GraphDefinition).filter_by(code=code_val).first():
        code_val = f"{code_val}_{int(datetime.utcnow().timestamp())}"
    tt_id = int(ticket_type_id) if ticket_type_id.isdigit() else None
    g = GraphDefinition(
        code=code_val,
        name=name.strip(),
        graph_kind=graph_kind,
        ticket_type_id=tt_id,
        is_active=True,
    )
    db.add(g)
    db.flush()
    db.add(
        GraphVersion(
            graph_id=g.id,
            version_number=1,
            status="draft",
            created_by_id=admin.id,
            graph_json={"grid": DEFAULT_DETAIL_LAYOUT["grid"], "nodes": [], "edges": []},
        )
    )
    db.commit()
    return RedirectResponse(
        f"/admin/builder?tab=graph&graph_id={g.id}&msg={quote('Граф создан')}&type=success",
        status_code=303,
    )


@router.post("/workflow/create-type-graph")
def create_workflow_for_type(
    ticket_type_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    admin = _need_admin(user)
    tt_id = int(ticket_type_id) if ticket_type_id.isdigit() else None
    tt = db.get(TicketType, tt_id) if tt_id else None
    existing = (
        db.query(GraphDefinition)
        .filter_by(graph_kind="workflow", ticket_type_id=tt_id)
        .first()
    )
    if existing:
        return RedirectResponse(
            f"/admin/builder?tab=workflow&wf_type_id={tt_id or ''}",
            status_code=303,
        )

    code = f"wf_type_{tt.code}" if tt else f"wf_global_{int(datetime.utcnow().timestamp())}"
    name = f"Маршрутизация: {tt.name}" if tt else "Общая схема маршрутизации"
    g = GraphDefinition(
        code=code,
        name=name,
        graph_kind="workflow",
        ticket_type_id=tt_id,
        is_active=True,
    )
    db.add(g)
    db.flush()
    starter_nodes = [
        {"id": "wf_start", "type": "state", "x": 60, "y": 120, "data": {"name": "Поступление заявки", "status_code": "new"}},
        {"id": "wf_cond", "type": "condition", "x": 340, "y": 120, "data": {"field": "priority", "op": "eq", "value": "critical"}},
        {"id": "wf_act", "type": "action", "x": 630, "y": 120, "data": {"name": "Срочная обработка", "set_status_code": "in_progress"}},
    ]
    starter_edges = [
        {"id": "we1", "source": "wf_start", "target": "wf_cond", "action": "next"},
        {"id": "we2", "source": "wf_cond", "target": "wf_act", "action": "true"},
    ]
    db.add(
        GraphVersion(
            graph_id=g.id,
            version_number=1,
            status="published",
            published_at=datetime.utcnow(),
            created_by_id=admin.id,
            graph_json={"nodes": starter_nodes, "edges": starter_edges},
        )
    )
    db.commit()
    return RedirectResponse(
        f"/admin/builder?tab=workflow&wf_type_id={tt_id or ''}&msg={quote('Индивидуальная схема маршрутизации создана')}&type=success",
        status_code=303,
    )


@router.post("/graph/{graph_id}/save")
def save_graph_version(
    graph_id: int,
    graph_json_text: str = Form(...),
    publish: str = Form("0"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    admin = _need_admin(user)
    graph = db.get(GraphDefinition, graph_id)
    if not graph:
        return _flash("graph", "Граф не найден", "danger")
    try:
        parsed = json.loads(graph_json_text)
        if not isinstance(parsed, dict) or "nodes" not in parsed:
            raise ValueError("JSON должен содержать ключ nodes")
    except Exception as exc:
        return RedirectResponse(
            f"/admin/builder?tab=graph&graph_id={graph_id}&msg={quote(f'Ошибка JSON: {exc}')}&type=danger",
            status_code=303,
        )

    last_ver = (
        db.query(GraphVersion)
        .filter(GraphVersion.graph_id == graph.id)
        .order_by(GraphVersion.version_number.desc())
        .first()
    )
    next_num = (last_ver.version_number + 1) if last_ver else 1
    is_pub = publish == "1"
    if is_pub:
        db.query(GraphVersion).filter(
            GraphVersion.graph_id == graph.id, GraphVersion.status == "published"
        ).update({"status": "archived"}, synchronize_session=False)

    db.add(
        GraphVersion(
            graph_id=graph.id,
            version_number=next_num,
            status="published" if is_pub else "draft",
            published_at=datetime.utcnow() if is_pub else None,
            created_by_id=admin.id,
            graph_json=parsed,
        )
    )
    db.commit()
    msg = f"Версия v{next_num} опубликована" if is_pub else f"Черновик v{next_num} сохранён"
    return RedirectResponse(
        f"/admin/builder?tab=graph&graph_id={graph.id}&msg={quote(msg)}&type=success",
        status_code=303,
    )


# --- Матрица прав (AccessPolicyRule) ---


@router.post("/permissions/create")
def create_access_rule(
    target_kind: str = Form("widget"),
    target_code: str = Form(...),
    ticket_type_id: str = Form(""),
    workflow_status_id: str = Form(""),
    subject_type: str = Form("role"),
    subject_value: str = Form(...),
    effect: str = Form("grant"),
    access_level: str = Form("read_only"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    db.add(
        AccessPolicyRule(
            target_kind=target_kind,
            target_code=target_code.strip(),
            ticket_type_id=int(ticket_type_id) if ticket_type_id.isdigit() else None,
            workflow_status_id=int(workflow_status_id) if workflow_status_id.isdigit() else None,
            subject_type=subject_type,
            subject_value=subject_value.strip(),
            effect=effect if effect in ("grant", "revoke") else "grant",
            access_level=access_level if access_level in ("hidden", "read_only", "editable") else "read_only",
            priority=100,
        )
    )
    db.commit()
    return _flash("permissions", "Правило доступа добавлено")


@router.post("/permissions/{rule_id}/delete")
def delete_access_rule(
    rule_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    rule = db.get(AccessPolicyRule, rule_id)
    if rule:
        db.delete(rule)
        db.commit()
    return _flash("permissions", "Правило доступа удалено")


@router.post("/permissions/matrix-save")
async def save_permissions_matrix(
    request: Request,
    subject_group: str = Form("all"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Массовое сохранение матрицы прав для ролей, должностей и всех сотрудников."""
    _need_admin(user)
    form = await request.form()

    # Формат имени поля: m__<subject_type>__<subject_value>__<target_kind>__<target_code>
    parsed_entries = []
    subjects_to_clear = set()
    for key, val in form.items():
        if not key.startswith("m__"):
            continue
        parts = key.split("__", 4)
        if len(parts) != 5:
            continue
        _, s_type, s_val, t_kind, t_code = parts
        subjects_to_clear.add((s_type, s_val, t_kind, t_code))
        if val in ("hidden", "read_only", "editable"):
            parsed_entries.append((s_type, s_val, t_kind, t_code, val))

    for s_type, s_val, t_kind, t_code in subjects_to_clear:
        if s_type == "role" and s_val == "admin":
            continue
        if s_type == "user" and s_val.isdigit():
            u = db.get(User, int(s_val))
            if u and (u.role == "admin" or u.username == "admin"):
                continue
        db.query(AccessPolicyRule).filter(
            AccessPolicyRule.subject_type == s_type,
            AccessPolicyRule.subject_value == s_val,
            AccessPolicyRule.target_kind == t_kind,
            AccessPolicyRule.target_code == t_code,
            AccessPolicyRule.ticket_type_id.is_(None),
            AccessPolicyRule.workflow_status_id.is_(None),
        ).delete(synchronize_session=False)

    for s_type, s_val, t_kind, t_code, level in parsed_entries:
        if s_type == "role" and s_val == "admin":
            continue
        if s_type == "user" and s_val.isdigit():
            u = db.get(User, int(s_val))
            if u and (u.role == "admin" or u.username == "admin"):
                continue
        db.add(
            AccessPolicyRule(
                target_kind=t_kind,
                target_code=t_code,
                subject_type=s_type,
                subject_value=s_val,
                effect="revoke" if level == "hidden" else "grant",
                access_level=level,
                priority=100,
            )
        )
    db.commit()
    return _flash("permissions", "Матрица прав доступа сохранена")


def _build_permission_groups(db: Session):
    groups = [
        {"title": g["title"], "kind": g["kind"], "items": list(g["items"])}
        for g in SYSTEM_PERMISSION_GROUPS
    ]
    widget_items = []
    seen_w = set()
    for pk, wmap in AVAILABLE_WIDGETS.items():
        for wk, wm in wmap.items():
            if wk not in seen_w:
                seen_w.add(wk)
                widget_items.append((wk, wm["title"]))
    groups.append({"title": "Блоки (виджеты) карточек", "kind": "widget", "items": widget_items})

    attrs = db.query(AttributeDefinition).order_by(AttributeDefinition.entity_kind, AttributeDefinition.id).all()
    if attrs:
        groups.append({
            "title": "Динамические поля и переменные (EAV)",
            "kind": "attribute",
            "items": [(f"attr.{a.code}", f"{a.label} ({a.entity_kind})") for a in attrs],
        })
    return groups


@router.get("/permissions/edit")
def permissions_editor_page(
    request: Request,
    subject_type: str,
    subject_value: str,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    admin = _need_admin(user)
    if subject_type == "role" and subject_value == "admin":
        return _flash("permissions", "Права роли Администратор всегда полные и не редактируются", "danger")
    if subject_type == "user" and subject_value.isdigit():
        target_u = db.get(User, int(subject_value))
        if target_u and (target_u.role == "admin" or target_u.username == "admin"):
            return _flash("permissions", "Права администратора всегда полные и не редактируются", "danger")
        subject_title = f"Сотрудник: {target_u.full_name}" if target_u else f"Пользователь #{subject_value}"
    elif subject_type == "role":
        rdef = db.query(RoleDefinition).filter_by(code=subject_value).first()
        subject_title = f"Роль: {rdef.name if rdef else subject_value}"
    elif subject_type == "position":
        subject_title = f"Должность: {subject_value}"
    else:
        subject_title = f"{subject_type}: {subject_value}"

    rules = (
        db.query(AccessPolicyRule)
        .filter(
            AccessPolicyRule.subject_type == subject_type,
            AccessPolicyRule.subject_value == subject_value,
            AccessPolicyRule.ticket_type_id.is_(None),
            AccessPolicyRule.workflow_status_id.is_(None),
        )
        .all()
    )
    current_map = {(r.target_kind, r.target_code): r.access_level for r in rules}
    groups = _build_permission_groups(db)

    return templates.TemplateResponse(
        "permissions_editor.html",
        {
            "request": request,
            "user": admin,
            "perms": get_user_permissions_bundle(db, admin),
            "active": "builder",
            "subject_type": subject_type,
            "subject_value": subject_value,
            "subject_title": subject_title,
            "groups": groups,
            "current_map": current_map,
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "success"),
        },
    )


@router.post("/permissions/edit")
async def permissions_editor_save(
    request: Request,
    subject_type: str = Form(...),
    subject_value: str = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _need_admin(user)
    if subject_type == "role" and subject_value == "admin":
        return _flash("permissions", "Права роли Администратор нельзя изменять", "danger")
    if subject_type == "user" and subject_value.isdigit():
        u = db.get(User, int(subject_value))
        if u and (u.role == "admin" or u.username == "admin"):
            return _flash("permissions", "Права администратора нельзя изменять", "danger")

    form = await request.form()
    db.query(AccessPolicyRule).filter(
        AccessPolicyRule.subject_type == subject_type,
        AccessPolicyRule.subject_value == subject_value,
        AccessPolicyRule.ticket_type_id.is_(None),
        AccessPolicyRule.workflow_status_id.is_(None),
    ).delete(synchronize_session=False)

    for key, val in form.items():
        if not key.startswith("perm__") or val not in ("hidden", "read_only", "editable"):
            continue
        _, t_kind, t_code = key.split("__", 2)
        db.add(
            AccessPolicyRule(
                target_kind=t_kind,
                target_code=t_code,
                subject_type=subject_type,
                subject_value=subject_value,
                effect="revoke" if val == "hidden" else "grant",
                access_level=val,
                priority=100,
            )
        )
    db.commit()
    return RedirectResponse(
        f"/admin/builder/permissions/edit?subject_type={quote(subject_type)}&subject_value={quote(subject_value)}&msg={quote('Все права доступа сохранены')}&type=success",
        status_code=303,
    )
