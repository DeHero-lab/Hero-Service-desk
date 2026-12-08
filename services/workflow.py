"""Workflow Engine: State Machine статусов, SLA и движок автоматической маршрутизации."""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from models import (
    AuditLog,
    Department,
    PRIORITIES,
    PRIORITY_LABELS,
    RoutingRule,
    SlaRule,
    Ticket,
    User,
    WorkflowStatus,
    WorkflowTransition,
)
from services.attributes import get_ticket_attribute_map


def get_initial_status(db: Session, workflow_id: int) -> WorkflowStatus:
    """Возвращает стартовый статус для указанного Workflow."""
    status = (
        db.query(WorkflowStatus)
        .filter(WorkflowStatus.workflow_id == workflow_id, WorkflowStatus.is_initial.is_(True))
        .order_by(WorkflowStatus.sort_order, WorkflowStatus.id)
        .first()
    )
    if not status:
        status = (
            db.query(WorkflowStatus)
            .filter(WorkflowStatus.workflow_id == workflow_id)
            .order_by(WorkflowStatus.sort_order, WorkflowStatus.id)
            .first()
        )
    if not status:
        raise ValueError(f"В Workflow #{workflow_id} не настроены статусы")
    return status


def get_available_transitions(
    db: Session, ticket: Ticket, user: User
) -> List[WorkflowTransition]:
    """Возвращает переходы State Machine, доступные пользователю из текущего статуса заявки."""
    if not ticket.ticket_type:
        return []
    transitions = (
        db.query(WorkflowTransition)
        .filter(
            WorkflowTransition.workflow_id == ticket.ticket_type.workflow_id,
            WorkflowTransition.from_status_id == ticket.status_id,
        )
        .order_by(WorkflowTransition.sort_order, WorkflowTransition.id)
        .all()
    )
    allowed: List[WorkflowTransition] = []
    for tr in transitions:
        roles = tr.allowed_roles_json or []
        if not roles:
            allowed.append(tr)
            continue
        if user.role in roles:
            allowed.append(tr)
            continue
        if "author" in roles and ticket.author_id == user.id:
            allowed.append(tr)
    return allowed


def execute_transition(
    db: Session, ticket: Ticket, transition: WorkflowTransition, user: User
) -> Tuple[bool, str]:
    """Проверяет обязательные поля и выполняет переход State Machine."""
    if transition.from_status_id != ticket.status_id:
        return False, "Переход недоступен из текущего статуса заявки"

    roles = transition.allowed_roles_json or []
    if roles and user.role not in roles and not ("author" in roles and ticket.author_id == user.id):
        return False, "Недостаточно прав для выполнения этого перехода"

    # Проверка обязательных полей перед переходом
    required_fields = transition.required_fields_json or []
    if required_fields:
        attr_map = get_ticket_attribute_map(db, ticket)
        missing: List[str] = []
        for field_key in required_fields:
            if field_key == "assignee_id" and not ticket.assignee_id:
                missing.append("Исполнитель")
            elif field_key == "department_id" and not ticket.department_id:
                missing.append("Отдел")
            elif field_key.startswith("attr."):
                code = field_key[5:]
                val = attr_map.get(code)
                if val is None or val == "" or val is False:
                    missing.append(code)
        if missing:
            return False, f"Для перехода «{transition.name}» заполните поля: {', '.join(missing)}"

    old_name = ticket.status_label
    new_status = db.get(WorkflowStatus, transition.to_status_id)
    if not new_status:
        return False, "Целевой статус не найден"

    ticket.status_id = new_status.id
    ticket.status_rel = new_status
    if new_status.is_resolved_state:
        ticket.resolved_at = datetime.utcnow()
    elif not new_status.is_closed_state:
        ticket.resolved_at = None

    ticket.updated_at = datetime.utcnow()
    db.add(
        AuditLog(
            ticket_id=ticket.id,
            user_id=user.id,
            action=f"Переход «{transition.name}»: {old_name} → {new_status.name}",
        )
    )
    return True, f"Статус изменён на «{new_status.name}»"


def _resolve_ticket_field(ticket: Ticket, attr_map: Dict[str, Any], field_key: str) -> Any:
    """Извлекает значение системного поля или кастомного атрибута `attr.<code >`."""
    if field_key == "priority":
        return ticket.priority
    if field_key == "ticket_type_code":
        return ticket.ticket_type.code if ticket.ticket_type else None
    if field_key == "status_code":
        return ticket.status_code
    if field_key == "department_id":
        return ticket.department_id
    if field_key == "assignee_id":
        return ticket.assignee_id
    if field_key == "author_role":
        return ticket.author.role if ticket.author else None
    if field_key == "title":
        return ticket.title
    if field_key == "description":
        return ticket.description
    if field_key.startswith("attr."):
        return attr_map.get(field_key[5:])
    return None


def _match_condition(actual: Any, operator: str, expected: Any) -> bool:
    """Проверяет одно условие RoutingRule."""
    if operator == "is_empty":
        return actual is None or actual == "" or actual is False
    if operator == "not_empty":
        return actual is not None and actual != "" and actual is not False

    if actual is None:
        return operator == "neq"

    if operator == "eq":
        return str(actual).lower() == str(expected).lower()
    if operator == "neq":
        return str(actual).lower() != str(expected).lower()
    if operator == "contains":
        return str(expected).lower() in str(actual).lower()
    if operator == "in":
        if isinstance(expected, list):
            items = [str(x).strip().lower() for x in expected]
        else:
            items = [x.strip().lower() for x in str(expected).split(",") if x.strip()]
        return str(actual).lower() in items
    if operator in ("gt", "lt"):
        try:
            a_num = float(actual)
            e_num = float(expected)
            return a_num > e_num if operator == "gt" else a_num < e_num
        except (TypeError, ValueError):
            return False
    return False


def evaluate_rule_conditions(
    ticket: Ticket, attr_map: Dict[str, Any], conditions_json: Dict[str, Any]
) -> bool:
    """Оценивает дерево условий (logic: AND | OR, rules: [...])."""
    if not conditions_json:
        return True
    rules = conditions_json.get("rules") or []
    if not rules:
        return True
    logic = str(conditions_json.get("logic") or "AND").upper()

    results = []
    for cond in rules:
        field_key = cond.get("field") or ""
        op = cond.get("op") or "eq"
        val = cond.get("value")
        actual = _resolve_ticket_field(ticket, attr_map, field_key)
        results.append(_match_condition(actual, op, val))

    return any(results) if logic == "OR" else all(results)


def apply_routing_rules(
    db: Session,
    ticket: Ticket,
    event: str,
    actor: Optional[User] = None,
) -> List[str]:
    """Применяет активные правила маршрутизации при создании/обновлении заявки.

    Возвращает список описаний выполненных действий (для AuditLog и flash-сообщений).
    """
    rules = (
        db.query(RoutingRule)
        .filter(
            RoutingRule.is_active.is_(True),
            RoutingRule.trigger_event.in_([event, "both"]),
        )
        .order_by(RoutingRule.priority_order, RoutingRule.id)
        .all()
    )
    if not rules:
        return []

    attr_map = get_ticket_attribute_map(db, ticket)
    applied_notes: List[str] = []

    for rule in rules:
        if rule.ticket_type_id is not None and rule.ticket_type_id != ticket.ticket_type_id:
            continue
        if not evaluate_rule_conditions(ticket, attr_map, rule.conditions_json or {}):
            continue

        actions = rule.actions_json or {}
        rule_changes: List[str] = []

        dept_id = actions.get("set_department_id")
        if dept_id:
            dept = db.get(Department, int(dept_id))
            if dept and ticket.department_id != dept.id:
                ticket.department_id = dept.id
                ticket.department = dept
                rule_changes.append(f"отдел → «{dept.name}»")

        assignee_id = actions.get("set_assignee_id")
        if assignee_id:
            emp = db.get(User, int(assignee_id))
            if emp and ticket.assignee_id != emp.id:
                ticket.assignee_id = emp.id
                ticket.assignee = emp
                rule_changes.append(f"исполнитель → {emp.full_name}")

        new_prio = actions.get("set_priority")
        if new_prio in PRIORITIES and ticket.priority != new_prio:
            ticket.priority = new_prio
            rule_changes.append(f"приоритет → «{PRIORITY_LABELS[new_prio]}»")

        status_code = actions.get("set_status_code")
        if status_code and ticket.ticket_type:
            target_status = (
                db.query(WorkflowStatus)
                .filter(
                    WorkflowStatus.workflow_id == ticket.ticket_type.workflow_id,
                    WorkflowStatus.code == status_code,
                )
                .first()
            )
            if target_status and ticket.status_id != target_status.id:
                ticket.status_id = target_status.id
                ticket.status_rel = target_status
                if target_status.is_resolved_state:
                    ticket.resolved_at = datetime.utcnow()
                rule_changes.append(f"статус → «{target_status.name}»")

        if rule_changes:
            summary = f"Правило «{rule.name}»: " + ", ".join(rule_changes)
            applied_notes.append(summary)
            db.add(
                AuditLog(
                    ticket_id=ticket.id,
                    user_id=actor.id if actor else None,
                    action=summary,
                )
            )

        if rule.stop_on_match:
            break

    return applied_notes


def _execute_workflow_action(
    db: Session,
    ticket: Ticket,
    actions: Dict[str, Any],
    node_name: str,
    actor: Optional[User],
) -> Optional[str]:
    changes: List[str] = []

    dept_id = actions.get("set_department_id")
    if dept_id:
        dept = db.get(Department, int(dept_id))
        if dept and ticket.department_id != dept.id:
            ticket.department_id = dept.id
            ticket.department = dept
            changes.append(f"отдел → «{dept.name}»")

    assignee_id = actions.get("set_assignee_id")
    if assignee_id:
        emp = db.get(User, int(assignee_id))
        if emp and ticket.assignee_id != emp.id:
            ticket.assignee_id = emp.id
            ticket.assignee = emp
            changes.append(f"исполнитель → {emp.full_name}")

    new_prio = actions.get("set_priority")
    if new_prio in PRIORITIES and ticket.priority != new_prio:
        ticket.priority = new_prio
        changes.append(f"приоритет → «{PRIORITY_LABELS[new_prio]}»")

    status_code = actions.get("set_status_code")
    if status_code and ticket.ticket_type:
        target_status = (
            db.query(WorkflowStatus)
            .filter(
                WorkflowStatus.workflow_id == ticket.ticket_type.workflow_id,
                WorkflowStatus.code == status_code,
            )
            .first()
        )
        if target_status and ticket.status_id != target_status.id:
            ticket.status_id = target_status.id
            ticket.status_rel = target_status
            if target_status.is_resolved_state:
                ticket.resolved_at = datetime.utcnow()
            changes.append(f"статус → «{target_status.name}»")

    if not changes:
        return None
    summary = f"Workflow-блок «{node_name}»: " + ", ".join(changes)
    db.add(
        AuditLog(
            ticket_id=ticket.id,
            user_id=actor.id if actor else None,
            action=summary,
        )
    )
    return summary


def apply_workflow_graph(
    db: Session,
    ticket: Ticket,
    event: str,
    actor: Optional[User] = None,
) -> List[str]:
    """Прогоняет заявку по опубликованной блок-схеме Workflow (GraphVersion)."""
    from services.graph_engine import get_published_graph

    graph_ver = get_published_graph(db, "workflow", ticket.ticket_type_id)
    if not graph_ver or not isinstance(graph_ver.graph_json, dict):
        return []

    graph_json = graph_ver.graph_json
    nodes_by_id = {str(n["id"]): n for n in (graph_json.get("nodes") or [])}
    edges = graph_json.get("edges") or []
    if not nodes_by_id:
        return []

    outgoing: Dict[str, List[Dict[str, Any]]] = {}
    incoming_count: Dict[str, int] = {nid: 0 for nid in nodes_by_id}
    for e in edges:
        src = str(e.get("source"))
        dst = str(e.get("target"))
        if src in nodes_by_id and dst in nodes_by_id:
            outgoing.setdefault(src, []).append(e)
            incoming_count[dst] = incoming_count.get(dst, 0) + 1

    attr_map = get_ticket_attribute_map(db, ticket)
    queue: List[str] = [nid for nid, cnt in incoming_count.items() if cnt == 0]
    if not queue:
        queue = list(nodes_by_id.keys())[:1]

    visited = set()
    notes: List[str] = []

    while queue:
        nid = queue.pop(0)
        if nid in visited:
            continue
        visited.add(nid)
        node = nodes_by_id.get(nid)
        if not node:
            continue

        ntype = node.get("type")
        data = node.get("data") or {}

        if ntype == "condition":
            actual = _resolve_ticket_field(ticket, attr_map, data.get("field") or "")
            cond_ok = _match_condition(actual, data.get("op") or "eq", data.get("value"))
            for edge in outgoing.get(nid, []):
                edge_act = str(edge.get("action") or "true").lower()
                if (cond_ok and edge_act in ("true", "show", "next", "")) or (
                    not cond_ok and edge_act == "false"
                ):
                    queue.append(str(edge.get("target")))
        else:
            if ntype == "action":
                note = _execute_workflow_action(
                    db, ticket, data, data.get("name") or "Действие", actor
                )
                if note:
                    notes.append(note)
            for edge in outgoing.get(nid, []):
                queue.append(str(edge.get("target")))

    return notes


def assign_ticket_sla(db: Session, ticket: Ticket) -> None:
    """Вычисляет крайний срок решения (SLA) по приоритету и типу заявки."""
    rules = (
        db.query(SlaRule)
        .filter(SlaRule.is_active.is_(True), SlaRule.priority == ticket.priority)
        .all()
    )
    if not rules:
        return
    rule = next((r for r in rules if r.ticket_type_id == ticket.ticket_type_id), None)
    if not rule:
        rule = next((r for r in rules if r.ticket_type_id is None), None)
    if rule:
        base_dt = ticket.created_at or datetime.utcnow()
        ticket.sla_due_at = base_dt + timedelta(hours=rule.resolution_hours)
        ticket.sla_breached = bool(datetime.utcnow() > ticket.sla_due_at and not ticket.is_resolved and not ticket.is_closed)


def check_sla_escalations(db: Session) -> int:
    """Проверяет открытые заявки с просроченным SLA и выполняет автоэскалацию."""
    now = datetime.utcnow()
    overdue_tickets = (
        db.query(Ticket)
        .filter(
            Ticket.sla_due_at.isnot(None),
            Ticket.sla_due_at < now,
            Ticket.sla_breached.is_(False),
        )
        .all()
    )
    count = 0
    for t in overdue_tickets:
        if t.is_resolved or t.is_closed:
            continue
        t.sla_breached = True
        msg = "Нарушен срок SLA — заявка просрочена"
        rule = (
            db.query(SlaRule)
            .filter(SlaRule.is_active.is_(True), SlaRule.priority == t.priority)
            .first()
        )
        if rule and rule.escalate_to_department_id and t.department_id != rule.escalate_to_department_id:
            dept = db.get(Department, rule.escalate_to_department_id)
            if dept:
                t.department_id = dept.id
                msg += f", эскалирована в отдел «{dept.name}»"
                if dept.manager_id and not t.assignee_id:
                    t.assignee_id = dept.manager_id
        elif t.department and t.department.manager_id and not t.assignee_id:
            t.assignee_id = t.department.manager_id
            msg += f", назначен руководитель отдела ({t.department.manager.full_name})"

        db.add(AuditLog(ticket_id=t.id, user_id=None, action=msg))
        count += 1
    if count:
        db.commit()
    return count
