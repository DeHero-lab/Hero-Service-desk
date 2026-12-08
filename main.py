"""Hero Desk — приложение FastAPI с сессионной авторизацией, ролями и Low-Code архитектурой."""
import os
import uuid
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import URLSafeTimedSerializer
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

import seed
from database import UPLOADS_DIR, get_db, init_db
from models import (
    PRIORITIES,
    PRIORITY_LABELS,
    RELATION_TYPES,
    ROLE_LABELS,
    ROLES,
    AccessPolicyRule,
    AttributeDefinition,
    AuditLog,
    Comment,
    Department,
    KnowledgeArticle,
    Organization,
    RoleDefinition,
    SavedFilter,
    Ticket,
    TicketAttachment,
    TicketRelation,
    TicketType,
    User,
    WorkflowStatus,
    WorkflowTransition,
)
from security import (
    SECRET_KEY,
    SESSION_COOKIE,
    SESSION_MAX_AGE,
    authenticate,
    get_current_user,
    hash_password,
    verify_password,
)
from services.attributes import (
    get_entity_attribute_map,
    get_entity_field_configs,
    get_ticket_attribute_map,
    get_type_field_configs,
    is_valid_file_magic,
    save_entity_attributes,
    save_ticket_attributes,
)
from security_middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from services.layout import AVAILABLE_WIDGETS, resolve_page_layout
from services.graph_engine import (
    build_filtered_page_context,
    get_published_graph,
    get_user_permissions_bundle,
    has_action_permission,
    validate_editable_attributes,
)
from services.workflow import (
    apply_routing_rules,
    apply_workflow_graph,
    assign_ticket_sla,
    check_sla_escalations,
    execute_transition,
    get_available_transitions,
    get_initial_status,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="Hero Desk")
app.state.serializer = URLSafeTimedSerializer(SECRET_KEY, salt="sd-session")
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)
_cors_origins = [o.strip() for o in os.getenv("SD_ALLOWED_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

from db_admin import router as db_admin_router  # noqa: E402
from admin_builder import router as admin_builder_router  # noqa: E402

app.include_router(db_admin_router)
app.include_router(admin_builder_router)


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    from database import SessionLocal

    with SessionLocal() as session:
        seed.seed_if_empty(session)


def fmt_dt(value: Optional[datetime]) -> str:
    return value.strftime("%d.%m.%Y %H:%M") if value else "—"


def humanize(value: Optional[datetime]) -> str:
    if not value:
        return "—"
    delta = datetime.utcnow() - value
    minutes = int(delta.total_seconds() // 60)
    if minutes < 1:
        return "только что"
    if minutes < 60:
        return f"{minutes} мин назад"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} ч назад"
    days = hours // 24
    if days == 1:
        return "вчера"
    return f"{days} дн назад"


templates.env.filters["dt"] = fmt_dt
templates.env.filters["ago"] = humanize


def flash(url: str, msg: str = "", type_: str = "success") -> RedirectResponse:
    if not msg:
        return RedirectResponse(url, status_code=303)
    sep = "&" if "?" in url else "?"
    return RedirectResponse(f"{url}{sep}msg={quote(msg)}&type={type_}", status_code=303)


def render(request: Request, template: str, user: Optional[User], **ctx):
    perms = ctx.get("perms")
    if perms is None:
        from database import SessionLocal
        with SessionLocal() as _db:
            perms = get_user_permissions_bundle(_db, user, ctx.get("ticket"))

    context = {
        "request": request,
        "user": user,
        "perms": perms,
        "priority_labels": PRIORITY_LABELS,
        "role_labels": ROLE_LABELS,
        "priorities": PRIORITIES,
        "msg": request.query_params.get("msg"),
        "msg_type": request.query_params.get("type", "success"),
        "now": datetime.utcnow(),
    }
    context.update(ctx)
    return templates.TemplateResponse(template, context)


def _needs_admin_setup(user: User) -> bool:
    if getattr(user, "must_change_credentials", False):
        return True
    if user.role == "admin" and user.username == "admin" and verify_password("admin", user.hashed_password):
        return True
    return False


def need_user(user: Optional[User]) -> User:
    if user is None:
        raise HTTPException(status_code=307, headers={"Location": "/login"})
    if _needs_admin_setup(user):
        raise HTTPException(status_code=307, headers={"Location": "/setup-admin"})
    return user


def need_staff(user: User) -> None:
    if user.role not in ("operator", "admin"):
        raise HTTPException(status_code=403, detail="Доступно только операторам и администраторам")


def set_session(response, user_id: int) -> None:
    token = app.state.serializer.dumps(user_id)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=(os.getenv("SD_HTTPS", "0") == "1"),
    )


# Авторизация


@app.get("/login")
def login_page(request: Request, user: Optional[User] = Depends(get_current_user)):
    if user:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", None)


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    account = authenticate(db, username, password)
    if not account:
        return flash("/login", "Неверный логин или пароль", "danger")
    target = "/setup-admin" if _needs_admin_setup(account) else "/"
    response = RedirectResponse(target, status_code=303)
    set_session(response, account.id)
    return response


@app.get("/setup-admin")
def setup_admin_page(request: Request, user: Optional[User] = Depends(get_current_user)):
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if not _needs_admin_setup(user):
        return RedirectResponse("/", status_code=303)
    return render(request, "setup_admin.html", user)


@app.post("/setup-admin")
def setup_admin_submit(
    new_username: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if not _needs_admin_setup(user):
        return RedirectResponse("/", status_code=303)

    uname = new_username.strip().lower()
    if len(uname) < 3 or uname == "admin":
        return flash("/setup-admin", "Укажите новый логин (минимум 3 символа, отличный от admin)", "danger")
    if len(new_password) < 8 or new_password == "admin":
        return flash("/setup-admin", "Пароль должен быть минимум 8 символов и отличаться от admin", "danger")
    if new_password != confirm_password:
        return flash("/setup-admin", "Пароли не совпадают", "danger")
    if db.query(User).filter(User.username == uname, User.id != user.id).first():
        return flash("/setup-admin", f"Логин «{uname}» уже занят", "danger")

    user.username = uname
    user.hashed_password = hash_password(new_password)
    user.must_change_credentials = False
    db.commit()
    return flash("/", "Логин и пароль администратора успешно обновлены")


@app.get("/logout")
def logout():
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


# Дашборд


def _is_staff_user(db: Session, user: User) -> bool:
    if user.role in ("operator", "admin"):
        return True
    rdef = db.query(RoleDefinition).filter_by(code=user.role).first()
    return bool(rdef and rdef.is_staff_role)


def _visible_tickets(db: Session, user: User):
    query = db.query(Ticket).options(
        joinedload(Ticket.ticket_type),
        joinedload(Ticket.status_rel),
        joinedload(Ticket.assignee),
    )
    if _is_staff_user(db, user):
        return query
    if user.is_client_manager and user.organization_id:
        org_user_ids = [
            uid for (uid,) in db.query(User.id).filter(User.organization_id == user.organization_id).all()
        ]
        if org_user_ids:
            return query.filter(Ticket.author_id.in_(org_user_ids))
    return query.filter(Ticket.author_id == user.id)


@app.get("/")
def dashboard(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    check_sla_escalations(db)
    base = _visible_tickets(db, user)
    all_tickets = base.all()

    total = len(all_tickets)
    new_count = sum(1 for t in all_tickets if t.status_rel and t.status_rel.is_initial)
    in_progress = sum(
        1
        for t in all_tickets
        if t.status_rel and not t.status_rel.is_initial and not t.is_resolved and not t.is_closed
    )
    resolved = sum(1 for t in all_tickets if t.is_resolved or t.is_closed)
    critical = sum(
        1 for t in all_tickets if t.priority == "critical" and not t.is_resolved and not t.is_closed
    )
    overdue_cut = datetime.utcnow() - timedelta(days=3)
    overdue = sum(
        1
        for t in all_tickets
        if not t.is_resolved and not t.is_closed and t.created_at < overdue_cut
    )

    today = datetime.utcnow().date()
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    weekdays = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"]
    created_series, resolved_series, day_labels = [], [], []
    for day in days:
        start = datetime.combine(day, datetime.min.time())
        end = start + timedelta(days=1)
        created_series.append(sum(1 for t in all_tickets if start <= t.created_at < end))
        resolved_series.append(
            sum(1 for t in all_tickets if t.resolved_at and start <= t.resolved_at < end)
        )
        day_labels.append(f"{weekdays[day.weekday()]} {day.strftime('%d.%m')}")

    ticket_types = db.query(TicketType).filter(TicketType.is_active.is_(True)).all()
    categories_data = {tt.name: 0 for tt in ticket_types}
    for t in all_tickets:
        tname = t.type_name
        categories_data[tname] = categories_data.get(tname, 0) + 1

    recent = sorted(all_tickets, key=lambda t: t.created_at, reverse=True)[:6]

    my_open = sum(
        1
        for t in all_tickets
        if t.assignee_id == user.id and not t.is_resolved and not t.is_closed
    )
    unassigned = 0
    if user.role in ("operator", "admin"):
        unassigned = sum(
            1
            for t in all_tickets
            if t.assignee_id is None and not t.is_resolved and not t.is_closed
        )

    return render(
        request,
        "dashboard.html",
        user,
        total=total,
        new_count=new_count,
        in_progress=in_progress,
        resolved=resolved,
        critical=critical,
        overdue=overdue,
        recent=recent,
        my_open=my_open,
        unassigned=unassigned,
        chart={
            "labels": day_labels,
            "created": created_series,
            "resolved": resolved_series,
            "categories": categories_data,
        },
    )


# Заявки


@app.get("/tickets")
def tickets_list(
    request: Request,
    priority: Optional[str] = None,
    type_id: Optional[str] = None,
    mine: Optional[str] = None,
    q: Optional[str] = None,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    check_sla_escalations(db)
    status_filter = request.query_params.get("status")
    query = _visible_tickets(db, user)

    if status_filter:
        query = query.join(WorkflowStatus, Ticket.status_id == WorkflowStatus.id).filter(
            WorkflowStatus.code == status_filter
        )
    if priority in PRIORITIES:
        query = query.filter(Ticket.priority == priority)
    if type_id and type_id.isdigit():
        query = query.filter(Ticket.ticket_type_id == int(type_id))
    if mine == "1":
        if user.role == "client":
            query = query.filter(Ticket.author_id == user.id)
        else:
            query = query.filter(Ticket.assignee_id == user.id)
    if q and q.strip():
        term = q.strip()
        pattern = f"%{term}%"
        conditions = [Ticket.title.ilike(pattern), Ticket.description.ilike(pattern)]
        if term.lstrip("#").isdigit():
            conditions.append(Ticket.id == int(term.lstrip("#")))
        query = query.filter(or_(*conditions))

    items = query.order_by(Ticket.created_at.desc()).all()

    all_visible = _visible_tickets(db, user).all()
    stats = {
        "all": len(all_visible),
        "open": sum(1 for t in all_visible if not t.is_resolved and not t.is_closed),
    }

    workflow_statuses = (
        db.query(WorkflowStatus)
        .order_by(WorkflowStatus.sort_order, WorkflowStatus.id)
        .all()
    )
    # Уникальные по коду для фильтра
    seen_codes = set()
    unique_statuses = []
    for st in workflow_statuses:
        if st.code not in seen_codes:
            seen_codes.add(st.code)
            unique_statuses.append(st)

    ticket_types = (
        db.query(TicketType)
        .filter(TicketType.is_active.is_(True))
        .order_by(TicketType.sort_order, TicketType.id)
        .all()
    )

    saved_filters = (
        db.query(SavedFilter)
        .filter(SavedFilter.user_id == user.id)
        .order_by(SavedFilter.created_at.desc())
        .all()
    )

    return render(
        request,
        "tickets.html",
        user,
        tickets=items,
        stats=stats,
        workflow_statuses=unique_statuses,
        ticket_types=ticket_types,
        saved_filters=saved_filters,
        can_manage=_is_staff_user(db, user),
        filters={
            "status": status_filter or "",
            "priority": priority or "",
            "type_id": type_id or "",
            "mine": mine or "",
            "q": q or "",
        },
    )


@app.post("/tickets/filters/save")
def ticket_filter_save(
    name: str = Form(...),
    query_string: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if not has_action_permission(db, user, "action.filter_save"):
        return flash("/tickets", "У вас нет прав на сохранение фильтров", "danger")
    clean_name = name.strip()
    if not clean_name:
        return flash("/tickets", "Введите название фильтра", "danger")
    db.add(SavedFilter(user_id=user.id, name=clean_name[:100], query_string=query_string.strip()))
    db.commit()
    target = f"/tickets?{query_string.strip()}" if query_string.strip() else "/tickets"
    return flash(target, f"Фильтр «{clean_name}» сохранён")


@app.post("/tickets/filters/{filter_id}/delete")
def ticket_filter_delete(
    filter_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    sf = db.get(SavedFilter, filter_id)
    if sf and sf.user_id == user.id:
        db.delete(sf)
        db.commit()
    return flash("/tickets", "Сохранённый фильтр удалён")


@app.get("/tickets/new")
def ticket_create_page(
    request: Request,
    type_id: Optional[int] = None,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket_types = (
        db.query(TicketType)
        .filter(TicketType.is_active.is_(True))
        .order_by(TicketType.sort_order, TicketType.id)
        .all()
    )
    if not ticket_types:
        return flash("/", "Администратор ещё не настроил типы заявок", "danger")

    selected_type = None
    if type_id:
        selected_type = next((t for t in ticket_types if t.id == type_id), None)
    if not selected_type:
        selected_type = ticket_types[0]

    field_configs = get_type_field_configs(db, selected_type.id, user.role)
    graph_ver = get_published_graph(db, "ticket_create", selected_type.id)
    if graph_ver:
        layout = build_filtered_page_context(
            db,
            graph_version=graph_ver,
            page_kind="ticket_create",
            user=user,
            field_configs=field_configs,
            ticket_type_id=selected_type.id,
            context_values={"ticket_type_code": selected_type.code},
        )
        field_configs = layout["field_configs"]
    else:
        layout = resolve_page_layout(db, "ticket_create", selected_type.id, user.role)
    all_users = db.query(User).order_by(User.full_name).all()
    kb_articles = (
        db.query(KnowledgeArticle)
        .filter(KnowledgeArticle.is_published.is_(True))
        .order_by(KnowledgeArticle.views_count.desc())
        .limit(5)
        .all()
    )

    return render(
        request,
        "ticket_create.html",
        user,
        layout=layout,
        ticket_types=ticket_types,
        selected_type=selected_type,
        default_priority=selected_type.default_priority,
        field_configs=field_configs,
        all_users=all_users,
        kb_articles=kb_articles,
        form_attrs={},
    )


@app.post("/tickets/new")
async def ticket_create(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if not has_action_permission(db, user, "action.ticket_create"):
        return flash("/tickets", "У вас нет прав на создание заявок", "danger")
    form_data = await request.form()

    raw_type_id = str(form_data.get("ticket_type_id") or "")
    ticket_type = db.get(TicketType, int(raw_type_id)) if raw_type_id.isdigit() else None
    if not ticket_type or not ticket_type.is_active:
        return flash("/tickets/new", "Выберите корректный тип заявки", "danger")

    title = str(form_data.get("title") or "").strip()
    description = str(form_data.get("description") or "").strip()
    priority = str(form_data.get("priority") or ticket_type.default_priority)
    if priority not in PRIORITIES:
        priority = ticket_type.default_priority

    if len(title) < 5 or len(description) < 10:
        return flash(
            f"/tickets/new?type_id={ticket_type.id}",
            "Тема — минимум 5 символов, описание — минимум 10",
            "danger",
        )

    initial_status = get_initial_status(db, ticket_type.workflow_id)
    now = datetime.utcnow()
    ticket = Ticket(
        ticket_type_id=ticket_type.id,
        status_id=initial_status.id,
        title=title,
        description=description,
        priority=priority,
        author_id=user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(ticket)
    db.flush()

    field_configs = get_type_field_configs(db, ticket_type.id, user.role)
    allowed_codes, _ = validate_editable_attributes(
        db,
        user=user,
        field_configs=field_configs,
        submitted_keys=list(form_data.keys()),
        ticket_type_id=ticket_type.id,
    )
    ok, errors, _ = await save_ticket_attributes(
        db, ticket, form_data, user, user.role, is_create=True, allowed_codes=set(allowed_codes)
    )
    if not ok:
        db.rollback()
        return flash(f"/tickets/new?type_id={ticket_type.id}", " ".join(errors), "danger")

    db.add(AuditLog(ticket_id=ticket.id, user_id=user.id, action="Заявка создана"))
    db.flush()

    # Автоматическая маршрутизация (Routing Rules + Workflow Flowchart) и расчёт SLA
    notes = apply_routing_rules(db, ticket, event="on_create", actor=user)
    notes.extend(apply_workflow_graph(db, ticket, event="on_create", actor=user))
    assign_ticket_sla(db, ticket)
    db.commit()

    msg = "Заявка успешно создана"
    if notes:
        msg += f" ({'; '.join(notes)})"
    return flash(f"/tickets/{ticket.id}", msg)


def _get_ticket_or_404(db: Session, ticket_id: int) -> Ticket:
    ticket = db.get(Ticket, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Заявка не найдена")
    return ticket


def _guarded_ticket(db: Session, user: User, ticket_id: int) -> Ticket:
    ticket = _get_ticket_or_404(db, ticket_id)
    if _is_staff_user(db, user):
        return ticket
    if ticket.author_id == user.id:
        return ticket
    if (
        user.is_client_manager
        and user.organization_id
        and ticket.author
        and ticket.author.organization_id == user.organization_id
    ):
        return ticket
    raise HTTPException(status_code=403, detail="Нет доступа к этой заявке")


def _log(db: Session, ticket: Ticket, user: User, action: str) -> None:
    db.add(AuditLog(ticket_id=ticket.id, user_id=user.id, action=action))


@app.get("/tickets/{ticket_id}")
def ticket_detail(
    request: Request,
    ticket_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket = _guarded_ticket(db, user, ticket_id)

    field_configs = get_type_field_configs(db, ticket.ticket_type_id, user.role)
    attr_values = get_ticket_attribute_map(db, ticket)
    graph_ver = get_published_graph(db, "ticket_detail", ticket.ticket_type_id)
    if graph_ver:
        ctx_vals = {"ticket_type_code": ticket.ticket_type.code if ticket.ticket_type else ""}
        for k, v in attr_values.items():
            ctx_vals[f"attr.{k}"] = v
        layout = build_filtered_page_context(
            db,
            graph_version=graph_ver,
            page_kind="ticket_detail",
            user=user,
            field_configs=field_configs,
            ticket=ticket,
            ticket_type_id=ticket.ticket_type_id,
            context_values=ctx_vals,
        )
        field_configs = layout["field_configs"]
    else:
        layout = resolve_page_layout(db, "ticket_detail", ticket.ticket_type_id, user.role)
    available_transitions = get_available_transitions(db, ticket, user)

    visible_comments = (
        ticket.comments if user.is_staff else ticket.public_comments()
    )
    departments = (
        db.query(Department)
        .filter(Department.is_active.is_(True))
        .order_by(Department.name)
        .all()
    )
    staff_users = (
        db.query(User)
        .filter(User.role.in_(("operator", "admin")))
        .order_by(User.full_name)
        .all()
    )
    all_users = db.query(User).order_by(User.full_name).all()

    ticket_relations = (
        db.query(TicketRelation)
        .filter(
            or_(
                TicketRelation.source_ticket_id == ticket.id,
                TicketRelation.target_ticket_id == ticket.id,
            )
        )
        .all()
    )

    can_edit_attrs = not ticket.is_closed and (user.is_staff or ticket.author_id == user.id)
    has_editable_attrs = any(cfg["can_edit"] for cfg in field_configs)

    return render(
        request,
        "ticket_detail.html",
        user,
        ticket=ticket,
        layout=layout,
        field_configs=field_configs,
        attr_values=attr_values,
        available_transitions=available_transitions,
        visible_comments=visible_comments,
        departments=departments,
        staff_users=staff_users,
        all_users=all_users,
        ticket_relations=ticket_relations,
        relation_types=RELATION_TYPES,
        can_edit_attrs=can_edit_attrs,
        has_editable_attrs=has_editable_attrs,
    )


@app.post("/tickets/{ticket_id}/transition")
def ticket_transition(
    ticket_id: int,
    transition_id: int = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket = _guarded_ticket(db, user, ticket_id)
    if not has_action_permission(db, user, "action.ticket_transition"):
        return flash(f"/tickets/{ticket.id}", "У вас нет прав на смену статуса", "danger")
    transition = db.get(WorkflowTransition, transition_id)
    if not transition or (
        ticket.ticket_type and transition.workflow_id != ticket.ticket_type.workflow_id
    ):
        return flash(f"/tickets/{ticket.id}", "Переход не найден", "danger")

    ok, msg = execute_transition(db, ticket, transition, user)
    if not ok:
        return flash(f"/tickets/{ticket.id}", msg, "danger")

    apply_routing_rules(db, ticket, event="on_update", actor=user)
    apply_workflow_graph(db, ticket, event="on_update", actor=user)
    db.commit()
    return flash(f"/tickets/{ticket.id}", msg)


@app.post("/tickets/{ticket_id}/update-meta")
def ticket_update_meta(
    ticket_id: int,
    priority: str = Form(...),
    department_id: str = Form(""),
    assignee_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    ticket = _get_ticket_or_404(db, ticket_id)
    changed = False

    if priority in PRIORITIES and priority != ticket.priority:
        if has_action_permission(db, user, "action.ticket_change_priority"):
            old = PRIORITY_LABELS.get(ticket.priority, ticket.priority)
            ticket.priority = priority
            assign_ticket_sla(db, ticket)
            _log(db, ticket, user, f"Приоритет изменён: {old} → {PRIORITY_LABELS[priority]}")
            changed = True

    new_dept_id = int(department_id) if department_id.strip().isdigit() else None
    if new_dept_id != ticket.department_id and has_action_permission(db, user, "action.ticket_change_dept"):
        dept = db.get(Department, new_dept_id) if new_dept_id else None
        ticket.department_id = dept.id if dept else None
        _log(
            db,
            ticket,
            user,
            f"Отдел изменён: {dept.name if dept else 'снят'}",
        )
        changed = True

    new_assignee_id = int(assignee_id) if assignee_id.strip().isdigit() else None
    if new_assignee_id != ticket.assignee_id and has_action_permission(db, user, "action.ticket_assign"):
        emp = db.get(User, new_assignee_id) if new_assignee_id else None
        if emp and not emp.is_staff:
            return flash(f"/tickets/{ticket.id}", "Некорректный исполнитель", "danger")
        ticket.assignee_id = emp.id if emp else None
        _log(
            db,
            ticket,
            user,
            f"Назначен исполнитель: {emp.full_name}" if emp else "Исполнитель снят",
        )
        changed = True

    if not changed:
        return flash(f"/tickets/{ticket.id}", "Изменений нет", "secondary")

    ticket.updated_at = datetime.utcnow()
    notes = apply_routing_rules(db, ticket, event="on_update", actor=user)
    notes.extend(apply_workflow_graph(db, ticket, event="on_update", actor=user))
    db.commit()

    msg = "Параметры заявки обновлены"
    if notes:
        msg += f" ({'; '.join(notes)})"
    return flash(f"/tickets/{ticket.id}", msg)


@app.post("/tickets/{ticket_id}/attributes")
async def ticket_attributes_save(
    request: Request,
    ticket_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket = _guarded_ticket(db, user, ticket_id)
    if ticket.is_closed and not user.is_staff:
        return flash(f"/tickets/{ticket.id}", "Закрытую заявку нельзя редактировать", "danger")

    form_data = await request.form()
    field_configs = get_type_field_configs(db, ticket.ticket_type_id, user.role)
    allowed_codes, _ = validate_editable_attributes(
        db,
        user=user,
        field_configs=field_configs,
        submitted_keys=list(form_data.keys()),
        ticket=ticket,
        ticket_type_id=ticket.ticket_type_id,
    )
    ok, errors, changed_labels = await save_ticket_attributes(
        db, ticket, form_data, user, user.role, is_create=False, allowed_codes=set(allowed_codes)
    )
    if not ok:
        db.rollback()
        return flash(f"/tickets/{ticket.id}", " ".join(errors), "danger")

    if changed_labels:
        _log(db, ticket, user, f"Обновлены поля: {', '.join(changed_labels)}")
        ticket.updated_at = datetime.utcnow()
        apply_routing_rules(db, ticket, event="on_update", actor=user)
        apply_workflow_graph(db, ticket, event="on_update", actor=user)
        db.commit()
        return flash(f"/tickets/{ticket.id}", "Дополнительные поля сохранены")

    return flash(f"/tickets/{ticket.id}", "Изменений нет", "secondary")


@app.post("/tickets/{ticket_id}/comments")
def ticket_comment(
    ticket_id: int,
    text: str = Form(...),
    is_internal: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket = _guarded_ticket(db, user, ticket_id)
    text = text.strip()
    if not text:
        return flash(f"/tickets/{ticket.id}", "Комментарий не может быть пустым", "danger")
    if ticket.is_closed and not user.is_staff:
        return flash(f"/tickets/{ticket.id}", "Закрытая заявка недоступна для комментариев", "danger")

    internal = bool(is_internal) and _is_staff_user(db, user) and has_action_permission(db, user, "action.ticket_comment_internal")
    if not internal and not has_action_permission(db, user, "action.ticket_comment_public"):
        return flash(f"/tickets/{ticket.id}", "У вас нет прав на отправку комментариев", "danger")
    db.add(
        Comment(
            ticket_id=ticket.id,
            author_id=user.id,
            text=text,
            is_internal=internal,
            created_at=datetime.utcnow(),
        )
    )
    ticket.updated_at = datetime.utcnow()
    db.commit()
    msg = "Внутренняя заметка добавлена" if internal else "Комментарий отправлен"
    return flash(f"/tickets/{ticket.id}", msg)


@app.post("/tickets/{ticket_id}/relations")
def ticket_relation_add(
    ticket_id: int,
    target_ticket_id: int = Form(...),
    relation_type: str = Form("relates_to"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    if not has_action_permission(db, user, "action.ticket_relations"):
        return flash(f"/tickets/{ticket_id}", "У вас нет прав на управление связями", "danger")
    ticket = _get_ticket_or_404(db, ticket_id)
    target = db.get(Ticket, target_ticket_id)
    if not target or target.id == ticket.id:
        return flash(f"/tickets/{ticket.id}", "Укажите корректный ID связанной заявки", "danger")

    exists = (
        db.query(TicketRelation)
        .filter_by(
            source_ticket_id=ticket.id,
            target_ticket_id=target.id,
            relation_type=relation_type,
        )
        .first()
    )
    if not exists:
        db.add(
            TicketRelation(
                source_ticket_id=ticket.id,
                target_ticket_id=target.id,
                relation_type=relation_type,
                created_by_id=user.id,
            )
        )
        _log(db, ticket, user, f"Добавлена связь с заявкой #{target.id}")
        db.commit()
    return flash(f"/tickets/{ticket.id}", f"Связь с заявкой #{target.id} добавлена")


@app.post("/tickets/{ticket_id}/relations/{relation_id}/delete")
def ticket_relation_delete(
    ticket_id: int,
    relation_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    rel = db.get(TicketRelation, relation_id)
    if rel and (rel.source_ticket_id == ticket_id or rel.target_ticket_id == ticket_id):
        db.delete(rel)
        db.commit()
    return flash(f"/tickets/{ticket_id}", "Связь удалена")


@app.get("/attachments/{attachment_id}/download")
def attachment_download(
    attachment_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    att = db.get(TicketAttachment, attachment_id)
    if not att:
        raise HTTPException(status_code=404, detail="Файл не найден")
    _guarded_ticket(db, user, att.ticket_id)
    path = os.path.join(UPLOADS_DIR, os.path.basename(att.storage_filename))
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Файл отсутствует на диске")
    return FileResponse(
        path,
        filename=att.original_filename,
        media_type="application/octet-stream",
        headers={"X-Content-Type-Options": "nosniff"},
    )


@app.post("/tickets/{ticket_id}/rate")
def ticket_rate(
    ticket_id: int,
    rating: int = Form(...),
    comment: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    ticket = _guarded_ticket(db, user, ticket_id)
    if not (ticket.is_resolved or ticket.is_closed):
        return flash(f"/tickets/{ticket.id}", "Оценить можно только решённую или закрытую заявку", "danger")
    if rating < 1 or rating > 5:
        return flash(f"/tickets/{ticket.id}", "Оценка должна быть от 1 до 5", "danger")
    ticket.csat_rating = rating
    ticket.csat_comment = comment.strip()[:300] or None
    _log(db, ticket, user, f"Поставлена оценка качества: {rating}/5 ★")
    db.commit()
    return flash(f"/tickets/{ticket.id}", "Спасибо за вашу оценку!")


@app.post("/tickets/{ticket_id}/delete")
def ticket_delete(
    ticket_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    if not has_action_permission(db, user, "action.ticket_delete"):
        return flash(f"/tickets/{ticket_id}", "У вас нет прав на удаление заявок", "danger")
    ticket = _get_ticket_or_404(db, ticket_id)
    ticket_num = ticket.id
    db.delete(ticket)
    db.commit()
    return flash("/tickets", f"Заявка #{ticket_num} удалена")


# База знаний (FAQ)


@app.get("/kb")
def kb_list(
    request: Request,
    q: Optional[str] = None,
    category: Optional[str] = None,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    query = db.query(KnowledgeArticle).filter(KnowledgeArticle.is_published.is_(True))
    if category and category.strip():
        query = query.filter(KnowledgeArticle.category == category.strip())
    if q and q.strip():
        pat = f"%{q.strip()}%"
        query = query.filter(or_(KnowledgeArticle.title.ilike(pat), KnowledgeArticle.content.ilike(pat)))
    articles = query.order_by(KnowledgeArticle.views_count.desc(), KnowledgeArticle.created_at.desc()).all()
    categories = [
        c for (c,) in db.query(KnowledgeArticle.category).distinct().order_by(KnowledgeArticle.category).all()
    ]
    ticket_types = db.query(TicketType).filter(TicketType.is_active.is_(True)).all()
    return render(
        request,
        "kb.html",
        user,
        articles=articles,
        categories=categories,
        ticket_types=ticket_types,
        q=q or "",
        selected_category=category or "",
        can_edit_kb=_is_staff_user(db, user),
    )


@app.post("/kb/create")
def kb_create(
    title: str = Form(...),
    category: str = Form("Общее"),
    content: str = Form(...),
    ticket_type_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    art = KnowledgeArticle(
        title=title.strip(),
        category=category.strip() or "Общее",
        content=content.strip(),
        ticket_type_id=int(ticket_type_id) if ticket_type_id.isdigit() else None,
        author_id=user.id,
    )
    db.add(art)
    db.commit()
    return flash(f"/kb/{art.id}", "Статья опубликована в Базе знаний")


@app.get("/kb/{article_id}")
def kb_detail(
    request: Request,
    article_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    art = db.get(KnowledgeArticle, article_id)
    if not art:
        raise HTTPException(status_code=404, detail="Статья не найдена")
    art.views_count += 1
    db.commit()
    return render(
        request,
        "kb_detail.html",
        user,
        article=art,
        can_edit_kb=_is_staff_user(db, user),
    )


@app.post("/kb/{article_id}/delete")
def kb_delete(
    article_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    need_staff(user)
    art = db.get(KnowledgeArticle, article_id)
    if art:
        db.delete(art)
        db.commit()
    return flash("/kb", "Статья удалена")


# Пользователи


@app.get("/users")
def users_page(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        return flash("/", "Раздел доступен только администратору", "danger")

    accounts = db.query(User).order_by(User.role, User.username).all()
    role_defs = db.query(RoleDefinition).order_by(RoleDefinition.id).all()
    departments = db.query(Department).order_by(Department.name).all()
    organizations = db.query(Organization).order_by(Organization.name).all()
    counts = dict(
        db.query(Ticket.author_id, func.count(Ticket.id)).group_by(Ticket.author_id).all()
    )
    assigned = dict(
        db.query(Ticket.assignee_id, func.count(Ticket.id))
        .filter(Ticket.assignee_id.isnot(None))
        .group_by(Ticket.assignee_id)
        .all()
    )
    return render(
        request,
        "users.html",
        user,
        accounts=accounts,
        role_defs=role_defs,
        role_map={r.code: r.name for r in role_defs},
        departments=departments,
        organizations=organizations,
        counts=counts,
        assigned=assigned,
    )


@app.post("/users/create")
def user_create(
    username: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(...),
    role: str = Form("client"),
    department_id: str = Form(""),
    organization_id: str = Form(""),
    is_org_manager: str = Form(""),
    phone: str = Form(""),
    position: str = Form(""),
    password: str = Form("12345"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    username = username.strip().lower()
    if not username or len(password) < 5:
        return flash("/users", "Проверьте логин и пароль (мин. 5 символов)", "danger")
    if db.query(User).filter(User.username == username).first():
        return flash("/users", f"Пользователь «{username}» уже существует", "danger")

    valid_roles = {r.code for r in db.query(RoleDefinition).all()} | set(ROLES)
    if role not in valid_roles:
        role = "client"

    dept_id = int(department_id) if department_id.isdigit() else None
    dept = db.get(Department, dept_id) if dept_id else None
    org_id = int(organization_id) if organization_id.isdigit() else None

    db.add(
        User(
            username=username,
            full_name=full_name.strip(),
            email=email.strip(),
            hashed_password=hash_password(password),
            role=role,
            department=dept.name if dept else None,
            department_id=dept.id if dept else None,
            organization_id=org_id,
            is_org_manager=(is_org_manager == "1"),
            phone=phone.strip() or None,
            position=position.strip() or None,
            created_at=datetime.utcnow(),
        )
    )
    db.commit()
    return flash("/users", f"Пользователь «{username}» создан")


@app.post("/users/{user_id}/role")
def user_change_role(
    user_id: int,
    role: str = Form(...),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    account = db.get(User, user_id)
    if not account:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    valid_roles = {r.code for r in db.query(RoleDefinition).all()} | set(ROLES)
    if role not in valid_roles:
        return flash("/users", "Неизвестная роль", "danger")
    if account.role == "admin" or account.username == "admin":
        return flash("/users", "Учётная запись администратора защищена от изменений. Логин и пароль меняются только в «База данных (Мастер)».", "danger")
    if account.id == user.id and role != "admin":
        return flash("/users", "Нельзя понизить собственную роль", "danger")
    account.role = role
    db.commit()
    return flash("/users", f"Роль пользователя {account.username} изменена")


@app.get("/users/{user_id}")
def user_card(
    request: Request,
    user_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if not _is_staff_user(db, user) and user.id != user_id:
        raise HTTPException(status_code=403, detail="Нет доступа к карточке сотрудника")
    profile = db.get(User, user_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    authored = (
        db.query(Ticket)
        .filter(Ticket.author_id == profile.id)
        .order_by(Ticket.created_at.desc())
        .limit(20)
        .all()
    )
    assigned_list = (
        db.query(Ticket)
        .filter(Ticket.assignee_id == profile.id)
        .order_by(Ticket.created_at.desc())
        .limit(20)
        .all()
    )
    departments = db.query(Department).order_by(Department.name).all()
    organizations = db.query(Organization).order_by(Organization.name).all()
    role_defs = db.query(RoleDefinition).order_by(RoleDefinition.id).all()

    personal_rules = (
        db.query(AccessPolicyRule)
        .filter(
            AccessPolicyRule.subject_type == "user",
            AccessPolicyRule.subject_value == str(profile.id),
        )
        .all()
    )
    user_perm_map = {
        f"{r.target_kind}:{r.target_code}": r.access_level for r in personal_rules
    }
    widget_items = [
        {"code": wid, "title": meta["title"]}
        for wid, meta in AVAILABLE_WIDGETS.get("ticket_detail", {}).items()
    ]
    attr_items = (
        db.query(AttributeDefinition)
        .filter(AttributeDefinition.entity_kind == "ticket", AttributeDefinition.is_active.is_(True))
        .order_by(AttributeDefinition.id)
        .all()
    )

    return render(
        request,
        "user_card.html",
        user,
        profile=profile,
        authored=authored,
        assigned_list=assigned_list,
        departments=departments,
        organizations=organizations,
        role_defs=role_defs,
        role_map={r.code: r.name for r in role_defs},
        user_perm_map=user_perm_map,
        widget_items=widget_items,
        attr_items=attr_items,
    )


@app.post("/users/{user_id}/update")
def user_card_update(
    user_id: int,
    username: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(...),
    role: str = Form("client"),
    phone: str = Form(""),
    position: str = Form(""),
    department_id: str = Form(""),
    organization_id: str = Form(""),
    is_org_manager: str = Form(""),
    new_password: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    profile = db.get(User, user_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if profile.role == "admin" or profile.username == "admin":
        return flash(
            f"/users/{profile.id}",
            "Учётная запись администратора защищена. Изменение логина и пароля доступно только через «База данных (Мастер)».",
            "danger",
        )

    clean_uname = username.strip().lower()
    if clean_uname and clean_uname != profile.username:
        if db.query(User).filter(User.username == clean_uname, User.id != profile.id).first():
            return flash(f"/users/{profile.id}", f"Логин «{clean_uname}» уже занят", "danger")
        profile.username = clean_uname

    profile.full_name = full_name.strip()
    profile.email = email.strip()
    profile.phone = phone.strip() or None
    profile.position = position.strip() or None

    valid_roles = {r.code for r in db.query(RoleDefinition).all()} | set(ROLES)
    if role in valid_roles:
        if not (profile.id == user.id and role != "admin"):
            profile.role = role

    if new_password.strip():
        if len(new_password.strip()) < 5:
            return flash(f"/users/{profile.id}", "Новый пароль должен быть минимум 5 символов", "danger")
        profile.hashed_password = hash_password(new_password.strip())

    dept_id = int(department_id) if department_id.isdigit() else None
    dept = db.get(Department, dept_id) if dept_id else None
    profile.department_id = dept.id if dept else None
    profile.department = dept.name if dept else None
    profile.organization_id = int(organization_id) if organization_id.isdigit() else None
    profile.is_org_manager = is_org_manager == "1"
    db.commit()
    return flash(f"/users/{profile.id}", "Все данные карточки пользователя обновлены")


@app.post("/users/{user_id}/permissions")
async def user_card_permissions(
    request: Request,
    user_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    profile = db.get(User, user_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if profile.role == "admin" or profile.username == "admin":
        return flash(
            f"/users/{profile.id}",
            "Права администратора всегда полные и не могут быть изменены.",
            "danger",
        )
    if profile.role == "admin" or profile.username == "admin":
        return flash(
            f"/users/{profile.id}",
            "Учётная запись администратора защищена. Изменение логина и пароля доступно только через «База данных (Мастер)».",
            "danger",
        )

    form = await request.form()
    db.query(AccessPolicyRule).filter(
        AccessPolicyRule.subject_type == "user",
        AccessPolicyRule.subject_value == str(profile.id),
    ).delete(synchronize_session=False)

    for key, val in form.items():
        if not key.startswith("perm__") or val not in ("hidden", "read_only", "editable"):
            continue
        _, t_kind, t_code = key.split("__", 2)
        db.add(
            AccessPolicyRule(
                target_kind=t_kind,
                target_code=t_code,
                subject_type="user",
                subject_value=str(profile.id),
                effect="revoke" if val == "hidden" else "grant",
                access_level=val,
                priority=100,
            )
        )
    db.commit()
    return flash(f"/users/{profile.id}", "Индивидуальные права сотрудника сохранены")


@app.post("/roles/create")
def role_create(
    name: str = Form(...),
    code: str = Form(""),
    description: str = Form(""),
    is_staff_role: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    import re as _re
    raw_code = (code or name).strip().lower()
    clean_code = _re.sub(r"[^a-z0-9_]+", "_", raw_code).strip("_")[:40]
    if not clean_code or clean_code == "admin":
        return flash("/users", "Некорректный код роли (или зарезервирован)", "danger")
    if db.query(RoleDefinition).filter_by(code=clean_code).first():
        return flash("/users", f"Роль «{clean_code}» уже существует", "danger")
    db.add(
        RoleDefinition(
            code=clean_code,
            name=name.strip(),
            description=description.strip() or None,
            is_system=False,
            is_staff_role=(is_staff_role == "1"),
        )
    )
    db.commit()
    return flash("/users", f"Роль «{name.strip()}» ({clean_code}) создана")


@app.post("/roles/{role_id}/delete")
def role_delete(
    role_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    rdef = db.get(RoleDefinition, role_id)
    if not rdef or rdef.code == "admin" or rdef.is_system:
        return flash("/users", "Системную роль нельзя удалить", "danger")
    db.delete(rdef)
    db.commit()
    return flash("/users", "Роль удалена")


# Организации и отделы


@app.get("/organizations")
def organizations_page(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    orgs = db.query(Organization).order_by(Organization.name).all()
    if not _is_staff_user(db, user):
        orgs = [o for o in orgs if o.id == user.organization_id]
    departments = db.query(Department).order_by(Department.name).all()
    all_users = db.query(User).order_by(User.full_name).all()
    return render(
        request,
        "organizations.html",
        user,
        organizations=orgs,
        departments=departments,
        all_users=all_users,
    )


@app.post("/organizations/create")
def organization_create(
    name: str = Form(...),
    org_type: str = Form("OOO"),
    inn: str = Form(""),
    phone: str = Form(""),
    email: str = Form(""),
    address: str = Form(""),
    manager_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    if db.query(Organization).filter_by(name=name.strip()).first():
        return flash("/organizations", "Организация с таким названием уже существует", "danger")
    mgr_id = int(manager_id) if manager_id.isdigit() else None
    org = Organization(
        name=name.strip(),
        org_type=org_type if org_type in ("OOO", "IP", "OTHER") else "OOO",
        inn=inn.strip() or None,
        phone=phone.strip() or None,
        email=email.strip() or None,
        address=address.strip() or None,
        manager_id=mgr_id,
    )
    db.add(org)
    db.flush()
    if mgr_id:
        mgr = db.get(User, mgr_id)
        if mgr:
            mgr.organization_id = org.id
            mgr.is_org_manager = True
    db.commit()
    return flash("/organizations", f"Организация «{org.name}» создана")


@app.get("/organizations/{org_id}")
def organization_card(
    request: Request,
    org_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    org = db.get(Organization, org_id)
    if not org:
        raise HTTPException(status_code=404, detail="Организация не найдена")
    if not _is_staff_user(db, user) and user.organization_id != org.id:
        raise HTTPException(status_code=403, detail="Нет доступа к карточке организации")

    emp_ids = [e.id for e in org.employees]
    org_tickets = (
        db.query(Ticket)
        .filter(Ticket.author_id.in_(emp_ids))
        .order_by(Ticket.created_at.desc())
        .all()
        if emp_ids
        else []
    )
    if not _is_staff_user(db, user) and not user.is_client_manager:
        org_tickets = [t for t in org_tickets if t.author_id == user.id]

    layout = resolve_page_layout(db, "organization_detail", None, user.role)
    entity_field_configs = get_entity_field_configs(db, "organization")
    entity_attr_values = get_entity_attribute_map(db, "organization", org.id)
    all_users = db.query(User).order_by(User.full_name).all()
    return render(
        request,
        "organization_card.html",
        user,
        org=org,
        org_tickets=org_tickets,
        layout=layout,
        entity_field_configs=entity_field_configs,
        entity_attr_values=entity_attr_values,
        all_users=all_users,
    )


AVATARS_DIR = os.path.join(UPLOADS_DIR, "avatars")


async def _save_photo_upload(photo_file) -> Optional[str]:
    if not photo_file or not getattr(photo_file, "filename", ""):
        return None
    content = await photo_file.read()
    if not content or len(content) > 5 * 1024 * 1024:
        return None
    ext = os.path.splitext(os.path.basename(photo_file.filename))[1].lower()[:10]
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        return None
    if not is_valid_file_magic(ext, content):
        return None
    os.makedirs(AVATARS_DIR, exist_ok=True)
    fname = f"photo_{uuid.uuid4().hex}{ext}"
    with open(os.path.join(AVATARS_DIR, fname), "wb") as f:
        f.write(content)
    return fname


@app.get("/uploads/{filename}")
def serve_upload_photo(filename: str, user: Optional[User] = Depends(get_current_user)):
    need_user(user)
    safe_name = os.path.basename(filename)
    path = os.path.join(AVATARS_DIR, safe_name)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Файл не найден")
    return FileResponse(
        path,
        headers={"X-Content-Type-Options": "nosniff", "Content-Disposition": "inline"},
    )


@app.post("/organizations/{org_id}/update")
async def organization_update(
    request: Request,
    org_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    org = db.get(Organization, org_id)
    if not org:
        raise HTTPException(status_code=404, detail="Организация не найдена")

    form = await request.form()
    org.name = str(form.get("name") or org.name).strip()
    org.org_type = str(form.get("org_type") or "OOO")
    org.inn = str(form.get("inn") or "").strip() or None
    org.phone = str(form.get("phone") or "").strip() or None
    org.email = str(form.get("email") or "").strip() or None
    org.address = str(form.get("address") or "").strip() or None
    org.notes = str(form.get("notes") or "").strip() or None
    raw_mgr = str(form.get("manager_id") or "")
    mgr_id = int(raw_mgr) if raw_mgr.isdigit() else None
    org.manager_id = mgr_id
    if mgr_id:
        mgr = db.get(User, mgr_id)
        if mgr:
            mgr.organization_id = org.id
            mgr.is_org_manager = True

    new_photo = await _save_photo_upload(form.get("photo"))
    if new_photo:
        org.photo_filename = new_photo

    db.commit()
    return flash(f"/organizations/{org.id}", "Карточка организации обновлена")


@app.post("/organizations/{org_id}/attributes")
async def organization_attributes_save(
    request: Request,
    org_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    form = await request.form()
    save_entity_attributes(db, "organization", org_id, form)
    db.commit()
    return flash(f"/organizations/{org_id}", "Дополнительные поля организации сохранены")


@app.get("/departments/{dept_id}")
def department_card(
    request: Request,
    dept_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if not _is_staff_user(db, user):
        raise HTTPException(status_code=403, detail="Доступно только сотрудникам поддержки")
    dept = db.get(Department, dept_id)
    if not dept:
        raise HTTPException(status_code=404, detail="Отдел не найден")

    dept_tickets = (
        db.query(Ticket)
        .filter(Ticket.department_id == dept.id)
        .order_by(Ticket.created_at.desc())
        .all()
    )
    layout = resolve_page_layout(db, "department_detail", None, user.role)
    entity_field_configs = get_entity_field_configs(db, "department")
    entity_attr_values = get_entity_attribute_map(db, "department", dept.id)
    all_users = db.query(User).order_by(User.full_name).all()
    return render(
        request,
        "department_card.html",
        user,
        dept=dept,
        dept_tickets=dept_tickets,
        layout=layout,
        entity_field_configs=entity_field_configs,
        entity_attr_values=entity_attr_values,
        all_users=all_users,
    )


@app.post("/departments/{dept_id}/update")
async def department_update(
    request: Request,
    dept_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    dept = db.get(Department, dept_id)
    if not dept:
        raise HTTPException(status_code=404, detail="Отдел не найден")

    form = await request.form()
    dept.name = str(form.get("name") or dept.name).strip()
    dept.description = str(form.get("description") or "").strip() or None
    raw_mgr = str(form.get("manager_id") or "")
    dept.manager_id = int(raw_mgr) if raw_mgr.isdigit() else None
    new_photo = await _save_photo_upload(form.get("photo"))
    if new_photo:
        dept.photo_filename = new_photo
    db.commit()
    return flash(f"/departments/{dept.id}", "Карточка отдела обновлена")


@app.post("/departments/{dept_id}/attributes")
async def department_attributes_save(
    request: Request,
    dept_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    form = await request.form()
    save_entity_attributes(db, "department", dept_id, form)
    db.commit()
    return flash(f"/departments/{dept_id}", "Дополнительные поля отдела сохранены")


@app.post("/departments/create")
def department_create(
    name: str = Form(...),
    description: str = Form(""),
    manager_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    import re as _re
    code = _re.sub(r"[^a-z0-9_]+", "_", name.strip().lower()).strip("_")[:40] or f"dept_{int(datetime.utcnow().timestamp())}"
    if db.query(Department).filter_by(code=code).first():
        code = f"{code}_{int(datetime.utcnow().timestamp())}"
    mgr_id = int(manager_id) if manager_id.isdigit() else None
    db.add(
        Department(
            code=code,
            name=name.strip(),
            description=description.strip() or None,
            manager_id=mgr_id,
        )
    )
    db.commit()
    return flash("/organizations", f"Отдел «{name.strip()}» создан")


@app.post("/departments/{dept_id}/manager")
def department_set_manager(
    dept_id: int,
    manager_id: str = Form(""),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    dept = db.get(Department, dept_id)
    if dept:
        dept.manager_id = int(manager_id) if manager_id.isdigit() else None
        db.commit()
    return flash("/organizations", "Руководитель отдела обновлён")


@app.post("/users/{user_id}/delete")
def user_delete(
    user_id: int,
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = need_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Только администратор")
    account = db.get(User, user_id)
    if not account:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if account.id == user.id:
        return flash("/users", "Нельзя удалить собственную учётную запись", "danger")
    if account.role == "admin":
        admin_count = db.query(User).filter(User.role == "admin").count()
        if admin_count <= 1:
            return flash("/users", "Нельзя удалить последнего администратора", "danger")

    username = account.username
    full_name = account.full_name

    assigned_tickets = (
        db.query(Ticket)
        .filter(Ticket.assignee_id == account.id, Ticket.author_id != account.id)
        .all()
    )
    now = datetime.utcnow()
    for ticket in assigned_tickets:
        ticket.assignee_id = None
        ticket.updated_at = now
        _log(db, ticket, user, f"Исполнитель {full_name} удалён, назначение снято")

    authored_tickets = db.query(Ticket).filter(Ticket.author_id == account.id).all()
    for ticket in authored_tickets:
        db.delete(ticket)
    db.flush()

    db.query(Comment).filter(Comment.author_id == account.id).delete(synchronize_session=False)
    db.query(AuditLog).filter(AuditLog.user_id == account.id).delete(synchronize_session=False)
    db.flush()

    db.expire_all()
    db.query(User).filter(User.id == user_id).delete(synchronize_session=False)
    db.commit()
    return flash("/users", f"Пользователь «{username}» удалён")
