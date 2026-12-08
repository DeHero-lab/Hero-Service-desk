"""Первичное наполнение базы данных рабочей версии Hero Desk.

При пустой базе создаются:
- системный администратор (admin / admin)
- отделы поддержки
- базовый Workflow (статусы и переходы State Machine)
- типы заявок и набор динамических EAV-атрибутов
- стандартные конфигурации модульных страниц (PageLayout)
- пример правила автоматической маршрутизации
"""
from datetime import datetime

from sqlalchemy.orm import Session

from models import (
    AccessPolicyRule,
    AttributeDefinition,
    Department,
    GraphDefinition,
    GraphVersion,
    KnowledgeArticle,
    PageLayout,
    RoleDefinition,
    RoutingRule,
    SlaRule,
    TicketType,
    TicketTypeAttribute,
    User,
    Workflow,
    WorkflowStatus,
    WorkflowTransition,
)
from security import hash_password
from services.layout import DEFAULT_CREATE_LAYOUT, DEFAULT_DETAIL_LAYOUT

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin"


def seed_if_empty(db: Session) -> bool:
    """Создаёт стартовые сущности Low-Code архитектуры при первом запуске."""
    changed = False

    # 1. Отделы
    if db.query(Department).count() == 0:
        dept_it = Department(
            code="it_support",
            name="ИТ-поддержка (1-я линия)",
            description="Общие вопросы по рабочим местам, оборудованию и ПО",
        )
        dept_net = Department(
            code="network_ops",
            name="Отдел сетей и ИБ",
            description="VPN, Wi-Fi, сетевые доступы и учётные записи",
        )
        dept_erp = Department(
            code="erp_team",
            name="Сопровождение бизнес-систем",
            description="1С, CRM, корпоративный портал",
        )
        db.add_all([dept_it, dept_net, dept_erp])
        db.flush()
        changed = True
    else:
        dept_it = db.query(Department).filter_by(code="it_support").first()
        dept_net = db.query(Department).filter_by(code="network_ops").first()

    # 2. Администратор
    if db.query(User).count() == 0:
        db.add(
            User(
                username=ADMIN_USERNAME,
                full_name="Администратор системы",
                email="admin@company.ru",
                hashed_password=hash_password(ADMIN_PASSWORD),
                role="admin",
                department="ИТ-поддержка (1-я линия)",
                department_id=dept_it.id if dept_it else None,
                must_change_credentials=True,
                created_at=datetime.utcnow(),
            )
        )
        changed = True

    # 2.5 Роли системы (RoleDefinition)
    if db.query(RoleDefinition).count() == 0:
        db.add_all([
            RoleDefinition(
                code="admin",
                name="Администратор",
                description="Полный доступ к системе и конструктору (системная роль)",
                is_system=True,
                is_staff_role=True,
            ),
            RoleDefinition(
                code="operator",
                name="Оператор",
                description="Обработка заявок и внутренние заметки",
                is_system=False,
                is_staff_role=True,
            ),
            RoleDefinition(
                code="client",
                name="Клиент",
                description="Создание заявок и просмотр обращений",
                is_system=True,
                is_staff_role=False,
            ),
        ])
        changed = True

    # 3. Workflow и State Machine
    if db.query(Workflow).count() == 0:
        wf = Workflow(
            name="Стандартный жизненный цикл",
            description="Базовый процесс обработки заявок (Новый → В работе → Ожидание → Решена → Закрыта)",
            is_default=True,
            is_active=True,
        )
        db.add(wf)
        db.flush()

        s_new = WorkflowStatus(
            workflow_id=wf.id,
            code="new",
            name="Новая",
            badge_class="bg-primary-subtle text-primary",
            is_initial=True,
            sort_order=10,
        )
        s_prog = WorkflowStatus(
            workflow_id=wf.id,
            code="in_progress",
            name="В работе",
            badge_class="bg-warning-subtle text-warning-emphasis",
            sort_order=20,
        )
        s_wait = WorkflowStatus(
            workflow_id=wf.id,
            code="waiting",
            name="Ожидает ответа",
            badge_class="bg-info-subtle text-info-emphasis",
            sort_order=30,
        )
        s_res = WorkflowStatus(
            workflow_id=wf.id,
            code="resolved",
            name="Решена",
            badge_class="bg-success-subtle text-success",
            is_resolved_state=True,
            sort_order=40,
        )
        s_closed = WorkflowStatus(
            workflow_id=wf.id,
            code="closed",
            name="Закрыта",
            badge_class="bg-secondary-subtle text-secondary",
            is_closed_state=True,
            sort_order=50,
        )
        db.add_all([s_new, s_prog, s_wait, s_res, s_closed])
        db.flush()

        transitions = [
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_new.id,
                to_status_id=s_prog.id,
                name="Взять в работу",
                button_style="btn-primary",
                allowed_roles_json=["operator", "admin"],
                sort_order=10,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_prog.id,
                to_status_id=s_wait.id,
                name="Запросить уточнение",
                button_style="btn-outline-info",
                allowed_roles_json=["operator", "admin"],
                sort_order=20,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_wait.id,
                to_status_id=s_prog.id,
                name="Возобновить работу",
                button_style="btn-outline-warning",
                allowed_roles_json=["operator", "admin", "author"],
                sort_order=30,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_prog.id,
                to_status_id=s_res.id,
                name="Отметить решённой",
                button_style="btn-success",
                allowed_roles_json=["operator", "admin"],
                required_fields_json=["assignee_id"],
                sort_order=40,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_res.id,
                to_status_id=s_closed.id,
                name="Подтвердить и закрыть",
                button_style="btn-secondary",
                allowed_roles_json=["author", "admin"],
                sort_order=50,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_res.id,
                to_status_id=s_prog.id,
                name="Вернуть в работу",
                button_style="btn-outline-danger",
                allowed_roles_json=["author", "operator", "admin"],
                sort_order=60,
            ),
            WorkflowTransition(
                workflow_id=wf.id,
                from_status_id=s_new.id,
                to_status_id=s_closed.id,
                name="Закрыть сразу",
                button_style="btn-outline-secondary",
                allowed_roles_json=["admin"],
                sort_order=70,
            ),
        ]
        db.add_all(transitions)
        changed = True
    else:
        wf = db.query(Workflow).filter_by(is_default=True).first() or db.query(Workflow).first()

    # 4. Типы заявок
    if db.query(TicketType).count() == 0 and wf:
        t_hw = TicketType(
            code="hardware",
            name="Оборудование",
            description="Неисправности ПК, мониторов, принтеров и оргтехники",
            icon="bi-pc-display",
            default_priority="medium",
            workflow_id=wf.id,
            sort_order=10,
        )
        t_sw = TicketType(
            code="software",
            name="ПО и сервисы",
            description="Установка программ, ошибки ОС, 1С и корпоративных приложений",
            icon="bi-window-stack",
            default_priority="medium",
            workflow_id=wf.id,
            sort_order=20,
        )
        t_net = TicketType(
            code="network",
            name="Сеть и VPN",
            description="Проблемы с интернетом, Wi-Fi, удалённым доступом VPN",
            icon="bi-wifi",
            default_priority="high",
            workflow_id=wf.id,
            sort_order=30,
        )
        t_acc = TicketType(
            code="access",
            name="Доступы и права",
            description="Выдача прав к папкам, почте и информационным системам",
            icon="bi-shield-lock",
            default_priority="medium",
            workflow_id=wf.id,
            sort_order=40,
        )
        t_other = TicketType(
            code="other",
            name="Общий запрос",
            description="Консультации и прочие обращения",
            icon="bi-three-dots",
            default_priority="low",
            workflow_id=wf.id,
            sort_order=50,
        )
        db.add_all([t_hw, t_sw, t_net, t_acc, t_other])
        db.flush()
        changed = True

        # 5. Примеры динамических EAV-атрибутов
        if db.query(AttributeDefinition).count() == 0:
            a_inv = AttributeDefinition(
                code="inventory_number",
                label="Инвентарный номер",
                field_type="text",
                placeholder="Например: INV-00421",
                help_text="Указан на наклейке на корпусе устройства",
            )
            a_os = AttributeDefinition(
                code="os_type",
                label="Операционная система",
                field_type="select",
                config_json={"choices": ["Windows 11", "Windows 10", "macOS", "Astra Linux", "Ubuntu"]},
            )
            a_room = AttributeDefinition(
                code="office_room",
                label="Кабинет / рабочее место",
                field_type="text",
                placeholder="Корпус А, каб. 305",
            )
            a_vpn = AttributeDefinition(
                code="vpn_remote",
                label="Работа из дома (удалённо)",
                field_type="checkbox",
            )
            a_deadline = AttributeDefinition(
                code="desired_date",
                label="Желаемый срок",
                field_type="date",
            )
            a_approver = AttributeDefinition(
                code="approver_id",
                label="Согласующий руководитель",
                field_type="user",
            )
            a_file = AttributeDefinition(
                code="attachment_file",
                label="Скриншот или документ",
                field_type="file",
                help_text="До 10 МБ",
            )
            db.add_all([a_inv, a_os, a_room, a_vpn, a_deadline, a_approver, a_file])
            db.flush()

            db.add_all([
                TicketTypeAttribute(ticket_type_id=t_hw.id, attribute_id=a_inv.id, sort_order=10, is_required_override=True),
                TicketTypeAttribute(ticket_type_id=t_hw.id, attribute_id=a_room.id, sort_order=20),
                TicketTypeAttribute(ticket_type_id=t_hw.id, attribute_id=a_file.id, sort_order=30),
                TicketTypeAttribute(ticket_type_id=t_sw.id, attribute_id=a_os.id, sort_order=10),
                TicketTypeAttribute(ticket_type_id=t_sw.id, attribute_id=a_file.id, sort_order=20),
                TicketTypeAttribute(ticket_type_id=t_net.id, attribute_id=a_vpn.id, sort_order=10),
                TicketTypeAttribute(ticket_type_id=t_net.id, attribute_id=a_room.id, sort_order=20),
                TicketTypeAttribute(ticket_type_id=t_acc.id, attribute_id=a_approver.id, sort_order=10, is_required_override=True),
                TicketTypeAttribute(ticket_type_id=t_acc.id, attribute_id=a_deadline.id, sort_order=20),
            ])

        # 6. Пример правила маршрутизации
        if db.query(RoutingRule).count() == 0 and dept_net:
            db.add(
                RoutingRule(
                    name="Сетевые заявки → Отдел сетей и ИБ",
                    ticket_type_id=t_net.id,
                    trigger_event="on_create",
                    priority_order=10,
                    stop_on_match=False,
                    is_active=True,
                    conditions_json={
                        "logic": "AND",
                        "rules": [{"field": "ticket_type_code", "op": "eq", "value": "network"}],
                    },
                    actions_json={"set_department_id": dept_net.id},
                )
            )

    # 7. Модульные макеты страниц (PageLayout)
    if db.query(PageLayout).count() == 0:
        db.add_all([
            PageLayout(
                name="Стандартная карточка заявки",
                page_kind="ticket_detail",
                ticket_type_id=None,
                role=None,
                is_active=True,
                layout_json=DEFAULT_DETAIL_LAYOUT,
            ),
            PageLayout(
                name="Стандартная форма создания заявки",
                page_kind="ticket_create",
                ticket_type_id=None,
                role=None,
                is_active=True,
                layout_json=DEFAULT_CREATE_LAYOUT,
            ),
        ])
        changed = True

    # 8. Стартовые графы (GraphDefinition + GraphVersion) и правила доступа RBAC/ABAC
    if db.query(GraphDefinition).count() == 0:
        g_detail = GraphDefinition(
            code="ticket_detail_default",
            name="Карточка заявки (основной граф)",
            graph_kind="ticket_detail",
            ticket_type_id=None,
            is_active=True,
        )
        g_create = GraphDefinition(
            code="ticket_create_default",
            name="Форма создания заявки (основной граф)",
            graph_kind="ticket_create",
            ticket_type_id=None,
            is_active=True,
        )
        db.add_all([g_detail, g_create])
        db.flush()

        detail_nodes = [
            {
                "id": "w1",
                "type": "widget",
                "x": 60,
                "y": 50,
                "data": {"widget_id": "main_info", "zone": "main", "order": 10, "title": "Основная информация"},
                "permissions": {"roles": {"client": "read_only", "operator": "editable", "admin": "editable"}},
            },
            {
                "id": "w2",
                "type": "widget",
                "x": 60,
                "y": 190,
                "data": {"widget_id": "custom_attributes", "zone": "main", "order": 20, "title": "Дополнительные параметры"},
                "permissions": {"roles": {"client": "editable", "operator": "editable", "admin": "editable"}},
            },
            {
                "id": "w3",
                "type": "widget",
                "x": 60,
                "y": 330,
                "data": {"widget_id": "comments_chat", "zone": "main", "order": 30, "title": "Переписка"},
                "permissions": {"roles": {"client": "editable", "operator": "editable", "admin": "editable"}},
            },
            {
                "id": "w4",
                "type": "widget",
                "x": 380,
                "y": 50,
                "data": {"widget_id": "metadata_sidebar", "zone": "sidebar", "order": 10, "title": "Метаданные и управление"},
                "permissions": {"roles": {"client": "read_only", "operator": "editable", "admin": "editable"}},
            },
            {
                "id": "w5",
                "type": "widget",
                "x": 380,
                "y": 190,
                "data": {"widget_id": "related_tickets", "zone": "sidebar", "order": 20, "title": "Связанные задачи"},
                "permissions": {"roles": {"client": "hidden", "operator": "editable", "admin": "editable"}},
            },
            {
                "id": "w6",
                "type": "widget",
                "x": 380,
                "y": 330,
                "data": {"widget_id": "history_log", "zone": "main", "order": 40, "title": "История изменений"},
                "permissions": {"roles": {"client": "hidden", "operator": "read_only", "admin": "read_only"}},
            },
        ]
        create_nodes = [
            {
                "id": "c1",
                "type": "widget",
                "x": 60,
                "y": 60,
                "data": {"widget_id": "create_core", "zone": "main", "order": 10, "title": "Описание проблемы"},
            },
            {
                "id": "c2",
                "type": "widget",
                "x": 60,
                "y": 210,
                "data": {"widget_id": "create_attributes", "zone": "main", "order": 20, "title": "Дополнительные параметры"},
            },
            {
                "id": "c3",
                "type": "widget",
                "x": 380,
                "y": 60,
                "data": {"widget_id": "create_tips", "zone": "sidebar", "order": 10, "title": "Как ускорить решение"},
            },
        ]
        db.add_all([
            GraphVersion(
                graph_id=g_detail.id,
                version_number=1,
                status="published",
                published_at=datetime.utcnow(),
                graph_json={"grid": DEFAULT_DETAIL_LAYOUT["grid"], "nodes": detail_nodes, "edges": []},
            ),
            GraphVersion(
                graph_id=g_create.id,
                version_number=1,
                status="published",
                published_at=datetime.utcnow(),
                graph_json={"grid": DEFAULT_CREATE_LAYOUT["grid"], "nodes": create_nodes, "edges": []},
            ),
        ])
        changed = True

    if db.query(GraphDefinition).filter_by(graph_kind="workflow").count() == 0:
        g_wf = GraphDefinition(
            code="workflow_default",
            name="Блок-схема маршрутизации и Workflow",
            graph_kind="workflow",
            ticket_type_id=None,
            is_active=True,
        )
        db.add(g_wf)
        db.flush()

        wf_nodes = [
            {
                "id": "wf_start",
                "type": "state",
                "x": 50,
                "y": 140,
                "data": {"name": "Вход заявки (on_create / on_update)", "status_code": "new"},
            },
            {
                "id": "wf_cond_net",
                "type": "condition",
                "x": 320,
                "y": 60,
                "data": {"field": "ticket_type_code", "op": "eq", "value": "network"},
            },
            {
                "id": "wf_act_net",
                "type": "action",
                "x": 610,
                "y": 60,
                "data": {
                    "name": "Отдел сетей и ИБ",
                    "set_department_id": dept_net.id if dept_net else None,
                    "set_priority": "",
                    "set_status_code": "",
                },
            },
            {
                "id": "wf_cond_crit",
                "type": "condition",
                "x": 320,
                "y": 240,
                "data": {"field": "priority", "op": "eq", "value": "critical"},
            },
            {
                "id": "wf_act_crit",
                "type": "action",
                "x": 610,
                "y": 240,
                "data": {
                    "name": "В работу (критичный)",
                    "set_department_id": dept_it.id if dept_it else None,
                    "set_status_code": "in_progress",
                },
            },
        ]
        wf_edges = [
            {"id": "we1", "source": "wf_start", "target": "wf_cond_net", "action": "next"},
            {"id": "we2", "source": "wf_cond_net", "target": "wf_act_net", "action": "true"},
            {"id": "we3", "source": "wf_start", "target": "wf_cond_crit", "action": "next"},
            {"id": "we4", "source": "wf_cond_crit", "target": "wf_act_crit", "action": "true"},
        ]
        db.add(
            GraphVersion(
                graph_id=g_wf.id,
                version_number=1,
                status="published",
                published_at=datetime.utcnow(),
                graph_json={"nodes": wf_nodes, "edges": wf_edges},
            )
        )
        changed = True

    if db.query(AccessPolicyRule).count() == 0 and wf:
        closed_st = db.query(WorkflowStatus).filter_by(workflow_id=wf.id, is_closed_state=True).first()
        if closed_st:
            db.add(
                AccessPolicyRule(
                    target_kind="widget",
                    target_code="custom_attributes",
                    workflow_status_id=closed_st.id,
                    subject_type="role",
                    subject_value="operator",
                    effect="grant",
                    access_level="read_only",
                    priority=100,
                )
            )
            changed = True

    # 9. Базовые правила SLA
    if db.query(SlaRule).count() == 0:
        db.add_all([
            SlaRule(name="Критический SLA (4 часа)", priority="critical", resolution_hours=4, escalate_to_department_id=dept_it.id if dept_it else None),
            SlaRule(name="Высокий SLA (8 часов)", priority="high", resolution_hours=8, escalate_to_department_id=dept_it.id if dept_it else None),
            SlaRule(name="Средний SLA (24 часа)", priority="medium", resolution_hours=24),
            SlaRule(name="Низкий SLA (72 часа)", priority="low", resolution_hours=72),
        ])
        changed = True

    # 10. Стартовые статьи Базы знаний (FAQ)
    if db.query(KnowledgeArticle).count() == 0:
        admin_u = db.query(User).filter_by(username=ADMIN_USERNAME).first()
        db.add_all([
            KnowledgeArticle(
                title="Как подключиться к корпоративному VPN из дома",
                category="Сеть и VPN",
                content="1. Откройте клиент OpenVPN / WireGuard на рабочем ноутбуке.\n2. Выберите профиль company-vpn.\n3. Введите корпоративный логин и пароль (как от почты).\n4. Если соединение обрывается, проверьте доступ в интернет и создайте заявку с типом «Сеть и VPN».",
                author_id=admin_u.id if admin_u else None,
            ),
            KnowledgeArticle(
                title="Что делать, если не печатает сетевой принтер",
                category="Оборудование",
                content="1. Проверьте, включён ли принтер и нет ли замятия бумаги.\n2. Убедитесь, что компьютер подключён к корпоративной сети.\n3. Посмотрите инвентарный номер на корпусе принтера (наклейка INV-...) и укажите его при подаче заявки.",
                author_id=admin_u.id if admin_u else None,
            ),
            KnowledgeArticle(
                title="Как запросить доступ к новой папке или 1С",
                category="Доступы и права",
                content="Для получения доступа выберите тип заявки «Доступы и права» и обязательно укажите согласующего руководителя — заявка автоматически пройдёт согласование.",
                author_id=admin_u.id if admin_u else None,
            ),
        ])
        changed = True

    if changed:
        db.commit()
    return changed


if __name__ == "__main__":
    from database import SessionLocal, init_db

    init_db()
    with SessionLocal() as session:
        created = seed_if_empty(session)
    print("Инициализация выполнена" if created else "База уже инициализирована")
