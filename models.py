"""Реляционная модель БД Hero Desk (модульная Low-Code архитектура)."""
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from database import Base

ROLES = ("client", "operator", "admin")
ROLE_LABELS = {
    "client": "Клиент",
    "operator": "Оператор",
    "admin": "Администратор",
}

PRIORITIES = ("low", "medium", "high", "critical")
PRIORITY_LABELS = {
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический",
}

ATTRIBUTE_TYPES = (
    ("text", "Строка (текст)"),
    ("textarea", "Многострочный текст"),
    ("number", "Число"),
    ("select", "Выпадающий список"),
    ("date", "Дата"),
    ("checkbox", "Флажок (чекбокс)"),
    ("file", "Файл (вложение)"),
    ("user", "Выбор пользователя"),
)
ATTRIBUTE_TYPE_LABELS = dict(ATTRIBUTE_TYPES)

RELATION_TYPES = (
    ("relates_to", "Связана с"),
    ("blocks", "Блокирует"),
    ("duplicate_of", "Дубликат"),
)
RELATION_TYPE_LABELS = dict(RELATION_TYPES)


class Department(Base):
    """Отдел / группа поддержки для маршрутизации заявок."""
    __tablename__ = "departments"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(50), unique=True, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    manager_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL", use_alter=True, name="fk_dept_manager"), nullable=True
    )
    photo_filename = Column(String(255), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    users = relationship("User", back_populates="department_rel", foreign_keys="User.department_id")
    manager = relationship("User", foreign_keys=[manager_id], post_update=True)
    tickets = relationship("Ticket", back_populates="department")


class RoleDefinition(Base):
    """Настраиваемые роли системы (admin — системная по умолчанию)."""
    __tablename__ = "role_definitions"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(40), unique=True, nullable=False, index=True)
    name = Column(String(100), nullable=False)
    description = Column(String(255), nullable=True)
    is_system = Column(Boolean, default=False, nullable=False)
    is_staff_role = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class Organization(Base):
    """Организация-клиент (ООО, ИП) с руководителем и сотрудниками."""
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(160), unique=True, nullable=False)
    org_type = Column(String(20), default="OOO", nullable=False)  # OOO | IP | OTHER
    inn = Column(String(20), nullable=True)
    phone = Column(String(40), nullable=True)
    email = Column(String(120), nullable=True)
    address = Column(String(255), nullable=True)
    notes = Column(Text, nullable=True)
    manager_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL", use_alter=True, name="fk_org_manager"), nullable=True
    )
    photo_filename = Column(String(255), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    employees = relationship("User", back_populates="organization", foreign_keys="User.organization_id")
    manager = relationship("User", foreign_keys=[manager_id], post_update=True)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(120), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(40), nullable=False, default="client")
    department = Column(String(120), nullable=True)
    department_id = Column(
        Integer, ForeignKey("departments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    organization_id = Column(
        Integer, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    is_org_manager = Column(Boolean, default=False, nullable=False)
    phone = Column(String(40), nullable=True)
    position = Column(String(120), nullable=True)
    must_change_credentials = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    department_rel = relationship("Department", back_populates="users", foreign_keys=[department_id])
    organization = relationship("Organization", back_populates="employees", foreign_keys=[organization_id])
    authored_tickets = relationship(
        "Ticket", back_populates="author", foreign_keys="Ticket.author_id"
    )
    assigned_tickets = relationship(
        "Ticket", back_populates="assignee", foreign_keys="Ticket.assignee_id"
    )
    comments = relationship("Comment", back_populates="author")
    audit_logs = relationship("AuditLog", back_populates="user")
    saved_filters = relationship("SavedFilter", back_populates="user", cascade="all, delete-orphan")

    @property
    def role_label(self) -> str:
        return ROLE_LABELS.get(self.role, self.role)

    @property
    def is_staff(self) -> bool:
        return self.role in ("operator", "admin")

    @property
    def is_client_manager(self) -> bool:
        if not self.organization_id:
            return False
        if self.is_org_manager:
            return True
        return bool(self.organization and self.organization.manager_id == self.id)

    @property
    def department_name(self) -> str:
        if self.department_rel:
            return self.department_rel.name
        return self.department or "—"


class Workflow(Base):
    """Жизненный цикл заявок (набор статусов и переходов State Machine)."""
    __tablename__ = "workflows"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    is_default = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    statuses = relationship(
        "WorkflowStatus",
        back_populates="workflow",
        cascade="all, delete-orphan",
        order_by="WorkflowStatus.sort_order",
    )
    transitions = relationship(
        "WorkflowTransition",
        back_populates="workflow",
        cascade="all, delete-orphan",
        order_by="WorkflowTransition.sort_order",
    )
    ticket_types = relationship("TicketType", back_populates="workflow")


class WorkflowStatus(Base):
    """Настраиваемый статус внутри Workflow."""
    __tablename__ = "workflow_statuses"
    __table_args__ = (
        UniqueConstraint("workflow_id", "code", name="uq_workflow_status_code"),
    )

    id = Column(Integer, primary_key=True, index=True)
    workflow_id = Column(
        Integer, ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code = Column(String(50), nullable=False)
    name = Column(String(100), nullable=False)
    badge_class = Column(
        String(80), default="bg-secondary-subtle text-secondary", nullable=False
    )
    is_initial = Column(Boolean, default=False, nullable=False)
    is_resolved_state = Column(Boolean, default=False, nullable=False)
    is_closed_state = Column(Boolean, default=False, nullable=False)
    sort_order = Column(Integer, default=0, nullable=False)

    workflow = relationship("Workflow", back_populates="statuses")


class WorkflowTransition(Base):
    """Разрешённый переход State Machine: from_status -> to_status."""
    __tablename__ = "workflow_transitions"

    id = Column(Integer, primary_key=True, index=True)
    workflow_id = Column(
        Integer, ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status_id = Column(
        Integer, ForeignKey("workflow_statuses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    to_status_id = Column(
        Integer, ForeignKey("workflow_statuses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = Column(String(100), nullable=False)
    button_style = Column(String(50), default="btn-outline-primary", nullable=False)
    allowed_roles_json = Column(JSON, default=list, nullable=False)
    required_fields_json = Column(JSON, default=list, nullable=False)
    sort_order = Column(Integer, default=0, nullable=False)

    workflow = relationship("Workflow", back_populates="transitions")
    from_status = relationship("WorkflowStatus", foreign_keys=[from_status_id])
    to_status = relationship("WorkflowStatus", foreign_keys=[to_status_id])


class TicketType(Base):
    """Настраиваемый тип заявки (замена захардкоженных категорий)."""
    __tablename__ = "ticket_types"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(50), unique=True, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    icon = Column(String(60), default="bi-ticket-detailed", nullable=False)
    default_priority = Column(String(20), default="medium", nullable=False)
    workflow_id = Column(Integer, ForeignKey("workflows.id"), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    sort_order = Column(Integer, default=0, nullable=False)

    workflow = relationship("Workflow", back_populates="ticket_types")
    type_attributes = relationship(
        "TicketTypeAttribute",
        back_populates="ticket_type",
        cascade="all, delete-orphan",
        order_by="TicketTypeAttribute.sort_order",
    )
    tickets = relationship("Ticket", back_populates="ticket_type")


class RoutingRule(Base):
    """Правило автоматической маршрутизации при создании или обновлении заявки."""
    __tablename__ = "routing_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=True, index=True
    )
    trigger_event = Column(String(20), default="both", nullable=False)
    priority_order = Column(Integer, default=100, nullable=False, index=True)
    stop_on_match = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    conditions_json = Column(JSON, nullable=False)
    actions_json = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket_type = relationship("TicketType")


class AttributeDefinition(Base):
    """Определение динамического поля (без миграций БД)."""
    __tablename__ = "attribute_definitions"

    id = Column(Integer, primary_key=True, index=True)
    entity_kind = Column(String(20), default="ticket", nullable=False, index=True)  # ticket | organization | department
    code = Column(String(64), unique=True, nullable=False, index=True)
    label = Column(String(120), nullable=False)
    field_type = Column(String(30), nullable=False)
    placeholder = Column(String(200), nullable=True)
    help_text = Column(String(300), nullable=True)
    is_required = Column(Boolean, default=False, nullable=False)
    default_value = Column(String(255), nullable=True)
    config_json = Column(JSON, default=dict, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    type_links = relationship(
        "TicketTypeAttribute", back_populates="attribute", cascade="all, delete-orphan"
    )


class TicketTypeAttribute(Base):
    """Привязка кастомного поля к конкретному типу заявки."""
    __tablename__ = "ticket_type_attributes"
    __table_args__ = (
        UniqueConstraint("ticket_type_id", "attribute_id", name="uq_type_attribute"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=False, index=True
    )
    attribute_id = Column(
        Integer, ForeignKey("attribute_definitions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sort_order = Column(Integer, default=0, nullable=False)
    is_required_override = Column(Boolean, nullable=True)
    editable_roles_json = Column(JSON, nullable=True)
    visible_roles_json = Column(JSON, nullable=True)

    ticket_type = relationship("TicketType", back_populates="type_attributes")
    attribute = relationship("AttributeDefinition", back_populates="type_links")


class Ticket(Base):
    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True, index=True)
    ticket_type_id = Column(Integer, ForeignKey("ticket_types.id"), nullable=False, index=True)
    status_id = Column(Integer, ForeignKey("workflow_statuses.id"), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    priority = Column(String(20), nullable=False, default="medium")
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    department_id = Column(
        Integer, ForeignKey("departments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assignee_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    resolved_at = Column(DateTime, nullable=True)
    sla_due_at = Column(DateTime, nullable=True)
    sla_breached = Column(Boolean, default=False, nullable=False)
    csat_rating = Column(Integer, nullable=True)
    csat_comment = Column(String(300), nullable=True)

    ticket_type = relationship("TicketType", back_populates="tickets")
    status_rel = relationship("WorkflowStatus")
    department = relationship("Department", back_populates="tickets")
    author = relationship(
        "User", back_populates="authored_tickets", foreign_keys=[author_id]
    )
    assignee = relationship(
        "User", back_populates="assigned_tickets", foreign_keys=[assignee_id]
    )
    attribute_values = relationship(
        "TicketAttributeValue", back_populates="ticket", cascade="all, delete-orphan"
    )
    attachments = relationship(
        "TicketAttachment", back_populates="ticket", cascade="all, delete-orphan"
    )
    comments = relationship(
        "Comment",
        back_populates="ticket",
        cascade="all, delete-orphan",
        order_by="Comment.created_at",
    )
    logs = relationship(
        "AuditLog",
        back_populates="ticket",
        cascade="all, delete-orphan",
        order_by="AuditLog.created_at",
    )

    @property
    def status_code(self) -> str:
        return self.status_rel.code if self.status_rel else "unknown"

    @property
    def status_label(self) -> str:
        return self.status_rel.name if self.status_rel else "—"

    @property
    def status_badge_class(self) -> str:
        return (
            self.status_rel.badge_class
            if self.status_rel
            else "bg-secondary-subtle text-secondary"
        )

    @property
    def is_closed(self) -> bool:
        return bool(self.status_rel and self.status_rel.is_closed_state)

    @property
    def is_resolved(self) -> bool:
        return bool(self.status_rel and self.status_rel.is_resolved_state)

    @property
    def type_name(self) -> str:
        return self.ticket_type.name if self.ticket_type else "—"

    @property
    def priority_label(self) -> str:
        return PRIORITY_LABELS.get(self.priority, self.priority)

    def public_comments(self):
        return [c for c in self.comments if not c.is_internal]

    def internal_comments(self):
        return [c for c in self.comments if c.is_internal]


class TicketAttachment(Base):
    """Файлы, прикреплённые к заявке (в т.ч. через динамические атрибуты типа 'file')."""
    __tablename__ = "ticket_attachments"

    id = Column(Integer, primary_key=True, index=True)
    ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    uploaded_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    original_filename = Column(String(255), nullable=False)
    storage_filename = Column(String(255), nullable=False)
    content_type = Column(String(120), nullable=True)
    size_bytes = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket = relationship("Ticket", back_populates="attachments")
    uploader = relationship("User")


class TicketAttributeValue(Base):
    """EAV-хранилище значений динамических полей."""
    __tablename__ = "ticket_attribute_values"
    __table_args__ = (
        UniqueConstraint("ticket_id", "attribute_id", name="uq_ticket_attr_value"),
        Index("ix_eav_attr_text", "attribute_id", "value_text"),
        Index("ix_eav_attr_num", "attribute_id", "value_number"),
        Index("ix_eav_attr_date", "attribute_id", "value_date"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    attribute_id = Column(
        Integer, ForeignKey("attribute_definitions.id", ondelete="CASCADE"), nullable=False, index=True
    )

    value_text = Column(Text, nullable=True)
    value_number = Column(Float, nullable=True)
    value_bool = Column(Boolean, nullable=True)
    value_date = Column(DateTime, nullable=True)
    value_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    value_file_id = Column(
        Integer, ForeignKey("ticket_attachments.id", ondelete="SET NULL"), nullable=True
    )
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    ticket = relationship("Ticket", back_populates="attribute_values")
    attribute = relationship("AttributeDefinition")
    user_ref = relationship("User", foreign_keys=[value_user_id])
    file_ref = relationship("TicketAttachment", foreign_keys=[value_file_id])


class TicketRelation(Base):
    """Связи между заявками (для виджета 'Связанные задачи')."""
    __tablename__ = "ticket_relations"
    __table_args__ = (
        UniqueConstraint(
            "source_ticket_id", "target_ticket_id", "relation_type", name="uq_ticket_relation"
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    source_ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    relation_type = Column(String(30), default="relates_to", nullable=False)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    source_ticket = relationship("Ticket", foreign_keys=[source_ticket_id])
    target_ticket = relationship("Ticket", foreign_keys=[target_ticket_id])
    created_by = relationship("User", foreign_keys=[created_by_id])

    @property
    def relation_label(self) -> str:
        return RELATION_TYPE_LABELS.get(self.relation_type, self.relation_type)


class Comment(Base):
    __tablename__ = "comments"

    id = Column(Integer, primary_key=True, index=True)
    ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    text = Column(Text, nullable=False)
    is_internal = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket = relationship("Ticket", back_populates="comments")
    author = relationship("User", back_populates="comments")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket = relationship("Ticket", back_populates="logs")
    user = relationship("User", back_populates="audit_logs")


class PageLayout(Base):
    """JSON-схема модульной сборки страниц заявки для Jinja2 и CSS Grid."""
    __tablename__ = "page_layouts"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    page_kind = Column(String(30), nullable=False, index=True)  # ticket_detail | ticket_create
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=True, index=True
    )
    role = Column(String(20), nullable=True, index=True)
    is_active = Column(Boolean, default=True, nullable=False)
    layout_json = Column(JSON, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    ticket_type = relationship("TicketType")


class GraphDefinition(Base):
    """Определение визуальной блок-схемы (графа формы, карточки или Workflow)."""
    __tablename__ = "graph_definitions"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    graph_kind = Column(String(30), nullable=False, index=True)  # ticket_create | ticket_detail | workflow
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=True, index=True
    )
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket_type = relationship("TicketType")
    versions = relationship(
        "GraphVersion",
        back_populates="graph",
        cascade="all, delete-orphan",
        order_by="GraphVersion.version_number.desc()",
    )


class GraphVersion(Base):
    """Версия JSON-графа (nodes + edges + viewport) с поддержкой draft/published."""
    __tablename__ = "graph_versions"
    __table_args__ = (
        UniqueConstraint("graph_id", "version_number", name="uq_graph_version_num"),
    )

    id = Column(Integer, primary_key=True, index=True)
    graph_id = Column(
        Integer, ForeignKey("graph_definitions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version_number = Column(Integer, default=1, nullable=False)
    status = Column(String(20), default="draft", nullable=False, index=True)  # draft | published | archived
    graph_json = Column(JSON, nullable=False)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    published_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    graph = relationship("GraphDefinition", back_populates="versions")
    created_by = relationship("User")


class AccessPolicyRule(Base):
    """Гранулярные права доступа (RBAC/ABAC + персональные grant/revoke) на блоки и поля."""
    __tablename__ = "access_policy_rules"

    id = Column(Integer, primary_key=True, index=True)
    target_kind = Column(String(20), nullable=False, index=True)  # widget | attribute
    target_code = Column(String(80), nullable=False, index=True)  # e.g. comments_chat, attr.inventory_number
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=True, index=True
    )
    workflow_status_id = Column(
        Integer, ForeignKey("workflow_statuses.id", ondelete="CASCADE"), nullable=True, index=True
    )
    subject_type = Column(String(20), nullable=False, index=True)  # role | department | author | user
    subject_value = Column(String(64), nullable=False, index=True)
    effect = Column(String(10), default="grant", nullable=False)  # grant | revoke
    access_level = Column(String(20), default="editable", nullable=False)  # hidden | read_only | editable
    priority = Column(Integer, default=100, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    ticket_type = relationship("TicketType")
    workflow_status = relationship("WorkflowStatus")


class SavedFilter(Base):
    """Сохранённый пользовательский фильтр в реестре заявок."""
    __tablename__ = "saved_filters"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    query_string = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="saved_filters")


class EntityAttributeValue(Base):
    """EAV-значения кастомных полей для Организаций и Отделов (без миграций БД)."""
    __tablename__ = "entity_attribute_values"
    __table_args__ = (
        UniqueConstraint("entity_kind", "entity_id", "attribute_id", name="uq_entity_attr_val"),
    )

    id = Column(Integer, primary_key=True, index=True)
    entity_kind = Column(String(20), nullable=False, index=True)  # organization | department
    entity_id = Column(Integer, nullable=False, index=True)
    attribute_id = Column(
        Integer, ForeignKey("attribute_definitions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    value_text = Column(Text, nullable=True)
    value_number = Column(Float, nullable=True)
    value_bool = Column(Boolean, nullable=True)
    value_date = Column(DateTime, nullable=True)
    value_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    attribute = relationship("AttributeDefinition")
    user_ref = relationship("User", foreign_keys=[value_user_id])


class SlaRule(Base):
    """Правила SLA: нормативные сроки реакции и решения по приоритету и типу."""
    __tablename__ = "sla_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    priority = Column(String(20), nullable=False, index=True)  # low | medium | high | critical
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="CASCADE"), nullable=True, index=True
    )
    resolution_hours = Column(Integer, default=24, nullable=False)
    escalate_to_department_id = Column(
        Integer, ForeignKey("departments.id", ondelete="SET NULL"), nullable=True
    )
    is_active = Column(Boolean, default=True, nullable=False)

    ticket_type = relationship("TicketType")
    escalate_department = relationship("Department")


class KnowledgeArticle(Base):
    """Статья Базы знаний (FAQ) для снижения нагрузки на поддержку."""
    __tablename__ = "knowledge_articles"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(80), default="Общее", nullable=False)
    content = Column(Text, nullable=False)
    ticket_type_id = Column(
        Integer, ForeignKey("ticket_types.id", ondelete="SET NULL"), nullable=True, index=True
    )
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    views_count = Column(Integer, default=0, nullable=False)
    is_published = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    ticket_type = relationship("TicketType")
    author = relationship("User")
