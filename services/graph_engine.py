"""Движок визуальных графов (GraphVersion), Field Logic и гранулярного доступа RBAC/ABAC."""
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from models import (
    AccessPolicyRule,
    GraphDefinition,
    GraphVersion,
    Ticket,
    User,
)
from services.layout import AVAILABLE_WIDGETS, GRID_PRESETS

ACCESS_RANK = {"hidden": 0, "read_only": 1, "editable": 2}
SUBJECT_BASE_PRIORITY = {"role": 100, "author": 200, "position": 250, "department": 300, "user": 400}


def get_published_graph(
    db: Session,
    graph_kind: str,
    ticket_type_id: Optional[int] = None,
) -> Optional[GraphVersion]:
    """Подбирает опубликованную версию графа (сначала для типа заявки, затем глобальную)."""
    candidates = (
        db.query(GraphVersion)
        .join(GraphDefinition, GraphVersion.graph_id == GraphDefinition.id)
        .filter(
            GraphDefinition.graph_kind == graph_kind,
            GraphDefinition.is_active.is_(True),
            GraphVersion.status == "published",
        )
        .order_by(GraphVersion.version_number.desc())
        .all()
    )
    exact = next((v for v in candidates if v.graph.ticket_type_id == ticket_type_id), None)
    if exact:
        return exact
    return next((v for v in candidates if v.graph.ticket_type_id is None), None)


def _rule_matches_subject(rule: AccessPolicyRule, user: User, ticket: Optional[Ticket]) -> bool:
    if rule.subject_type == "role":
        return rule.subject_value == user.role
    if rule.subject_type == "position":
        return bool(user.position) and user.position.strip().lower() == rule.subject_value.strip().lower()
    if rule.subject_type == "department":
        return user.department_id is not None and str(user.department_id) == str(rule.subject_value)
    if rule.subject_type == "author":
        return ticket is not None and ticket.author_id == user.id
    if rule.subject_type == "user":
        return str(user.id) == str(rule.subject_value)
    return False


def resolve_target_access(
    db: Session,
    user: User,
    target_kind: str,
    target_code: str,
    ticket: Optional[Ticket] = None,
    ticket_type_id: Optional[int] = None,
    node_permissions: Optional[Dict[str, Any]] = None,
    default_level: str = "editable",
) -> str:
    """Вычисляет итоговый уровень доступа: 'hidden' | 'read_only' | 'editable'."""
    # У администратора всегда полные права на всё без ограничений
    if user.role == "admin":
        return "editable"

    level = default_level
    eff_type_id = ticket.ticket_type_id if ticket else ticket_type_id
    eff_status_id = ticket.status_id if ticket else None

    # 1. Базовые права из JSON-узла графа
    if node_permissions:
        role_map = node_permissions.get("roles") or {}
        if user.role in role_map:
            level = role_map[user.role]
        user_map = node_permissions.get("users") or {}
        if str(user.id) in user_map:
            level = user_map[str(user.id)]

    # 2. Правила из БД (AccessPolicyRule)
    rules = (
        db.query(AccessPolicyRule)
        .filter(
            AccessPolicyRule.target_kind == target_kind,
            AccessPolicyRule.target_code == target_code,
        )
        .all()
    )

    matched: List[Tuple[int, AccessPolicyRule]] = []
    for r in rules:
        if r.ticket_type_id is not None and r.ticket_type_id != eff_type_id:
            continue
        if r.workflow_status_id is not None and r.workflow_status_id != eff_status_id:
            continue
        if not _rule_matches_subject(r, user, ticket):
            continue
        score = SUBJECT_BASE_PRIORITY.get(r.subject_type, 100) + r.priority
        if r.workflow_status_id is not None:
            score += 1000  # Статусное правило (например, Closed -> read_only) имеет наивысший вес
        matched.append((score, r))

    if matched:
        matched.sort(key=lambda item: (item[0], 1 if item[1].effect == "revoke" else 0))
        top_rule = matched[-1][1]
        if top_rule.effect == "revoke":
            # При явном отзыве прав понижаем доступ (или скрываем)
            level = top_rule.access_level if top_rule.access_level in ("hidden", "read_only") else "hidden"
        else:
            level = top_rule.access_level

    return level if level in ACCESS_RANK else "hidden"


def evaluate_field_logic(
    graph_json: Dict[str, Any],
    context_values: Dict[str, Any],
) -> Dict[str, Dict[str, bool]]:
    """Обрабатывает условные связи (edges) внутри графа формы (Field Logic).

    Возвращает словарь {attr_code: {"visible": bool, "required": bool}}.
    """
    nodes_by_id = {str(n["id"]): n for n in (graph_json.get("nodes") or [])}
    edges = graph_json.get("edges") or []
    effects: Dict[str, Dict[str, bool]] = {}

    for edge in edges:
        src = nodes_by_id.get(str(edge.get("source")))
        dst = nodes_by_id.get(str(edge.get("target")))
        if not src or not dst or src.get("type") != "condition" or dst.get("type") != "attribute":
            continue

        cfg = src.get("data") or {}
        field_key = cfg.get("field", "")
        op = cfg.get("op", "eq")
        expected = cfg.get("value")
        actual = context_values.get(field_key)

        cond_ok = False
        if op == "eq":
            cond_ok = str(actual or "").lower() == str(expected or "").lower()
        elif op == "neq":
            cond_ok = str(actual or "").lower() != str(expected or "").lower()
        elif op == "not_empty":
            cond_ok = actual is not None and actual != "" and actual is not False

        attr_code = (dst.get("data") or {}).get("code")
        if not attr_code:
            continue
        action = edge.get("action") or "show"  # show | hide | require
        entry = effects.setdefault(attr_code, {"visible": True, "required": False})
        if action == "show":
            entry["visible"] = cond_ok
        elif action == "hide":
            entry["visible"] = not cond_ok
        elif action == "require" and cond_ok:
            entry["required"] = True

    return effects


def build_filtered_page_context(
    db: Session,
    graph_version: GraphVersion,
    page_kind: str,
    user: User,
    field_configs: List[Dict[str, Any]],
    ticket: Optional[Ticket] = None,
    ticket_type_id: Optional[int] = None,
    context_values: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Фильтрует виджеты и поля графа по правам сотрудника перед передачей в Jinja2."""
    graph_json = graph_version.graph_json or {}
    nodes = graph_json.get("nodes") or []
    registry = AVAILABLE_WIDGETS.get(page_kind, {})

    # 1. Фильтрация виджетов
    zones: Dict[str, List[Dict[str, Any]]] = {"top": [], "main": [], "sidebar": [], "bottom": []}
    widget_nodes = [n for n in nodes if n.get("type") == "widget"]
    widget_nodes.sort(key=lambda n: int((n.get("data") or {}).get("order", 100)))

    for node in widget_nodes:
        data = node.get("data") or {}
        widget_id = data.get("widget_id")
        if widget_id not in registry:
            continue
        access = resolve_target_access(
            db,
            user=user,
            target_kind="widget",
            target_code=widget_id,
            ticket=ticket,
            ticket_type_id=ticket_type_id,
            node_permissions=node.get("permissions"),
            default_level="editable",
        )
        if access == "hidden":
            continue

        meta = registry[widget_id]
        zone = data.get("zone") or meta["default_zone"]
        if zone not in zones:
            zone = "main"

        zones[zone].append(
            {
                "id": widget_id,
                "zone": zone,
                "order": int(data.get("order", 100)),
                "title": data.get("title") or meta["title"],
                "template": meta["template"],
                "icon": meta["icon"],
                "options": data.get("options") or {},
                "access_level": access,  # 'read_only' | 'editable'
                "readonly": (access == "read_only"),
            }
        )

    # 2. Фильтрация полей + Field Logic
    logic_effects = evaluate_field_logic(graph_json, context_values or {})
    attr_nodes_by_code = {
        (n.get("data") or {}).get("code"): n for n in nodes if n.get("type") == "attribute"
    }

    filtered_fields: List[Dict[str, Any]] = []
    for cfg in field_configs:
        code = cfg["code"]
        logic = logic_effects.get(code)
        if logic and not logic["visible"]:
            continue
        node = attr_nodes_by_code.get(code)
        access = resolve_target_access(
            db,
            user=user,
            target_kind="attribute",
            target_code=f"attr.{code}",
            ticket=ticket,
            ticket_type_id=ticket_type_id,
            node_permissions=node.get("permissions") if node else None,
            default_level="editable" if cfg.get("can_edit", True) else "read_only",
        )
        if access == "hidden":
            continue

        cfg_copy = dict(cfg)
        cfg_copy["access_level"] = access
        cfg_copy["can_edit"] = access == "editable"
        if logic and logic["required"]:
            cfg_copy["required"] = True
        filtered_fields.append(cfg_copy)

    grid = graph_json.get("grid") or {}
    preset = grid.get("preset", "2-col")
    preset_info = GRID_PRESETS.get(preset, GRID_PRESETS["2-col"])

    return {
        "layout_id": graph_version.id,
        "layout_name": f"{graph_version.graph.name} v{graph_version.version_number}",
        "preset": preset,
        "preset_class": preset_info["class"],
        "columns": grid.get("columns") or "minmax(0, 2fr) minmax(300px, 1fr)",
        "gap": grid.get("gap") or "1.25rem",
        "zones": zones,
        "field_configs": filtered_fields,
    }


def validate_editable_attributes(
    db: Session,
    user: User,
    field_configs: List[Dict[str, Any]],
    submitted_keys: List[str],
    ticket: Optional[Ticket] = None,
    ticket_type_id: Optional[int] = None,
) -> Tuple[List[str], List[str]]:
    """Серверная защита: разделяет присланные поля на разрешённые и отклонённые (без права editable)."""
    allowed: List[str] = []
    rejected: List[str] = []
    cfg_codes = {c["code"] for c in field_configs}

    for raw_key in submitted_keys:
        if not raw_key.startswith("attr_"):
            continue
        code = raw_key[5:]
        if code not in cfg_codes:
            rejected.append(code)
            continue
        access = resolve_target_access(
            db,
            user=user,
            target_kind="attribute",
            target_code=f"attr.{code}",
            ticket=ticket,
            ticket_type_id=ticket_type_id,
        )
        if access == "editable":
            allowed.append(code)
        else:
            rejected.append(code)

    return allowed, rejected


def has_action_permission(db: Session, user: User, action_code: str) -> bool:
    """Проверяет право сотрудника на действие/кнопку/раздел системы."""
    if user.role == "admin":
        return True
    lvl = resolve_target_access(
        db,
        user=user,
        target_kind="action",
        target_code=action_code,
        default_level="editable",
    )
    return lvl != "hidden"


ALL_ACTION_CODES = (
    "nav.dashboard",
    "nav.tickets",
    "nav.ticket_create",
    "nav.organizations",
    "nav.users",
    "nav.builder",
    "nav.kb",
    "action.ticket_create",
    "action.ticket_delete",
    "action.ticket_comment_public",
    "action.ticket_comment_internal",
    "action.ticket_transition",
    "action.ticket_assign",
    "action.ticket_change_priority",
    "action.ticket_change_dept",
    "action.ticket_relations",
    "action.filter_save",
    "action.org_edit",
    "action.dept_edit",
)

ALL_SYS_FIELDS = (
    "sys.title",
    "sys.description",
    "sys.priority",
    "sys.department",
    "sys.assignee",
    "sys.status",
)


def get_user_permissions_bundle(
    db: Session,
    user: Optional[User],
    ticket: Optional[Ticket] = None,
) -> Dict[str, Any]:
    """Возвращает полный словарь прав для шаблонов и маршрутов: actions{code: bool} и sys{code: level}."""
    if user is None:
        return {"actions": {}, "sys": {}}
    if user.role == "admin":
        return {
            "actions": {code: True for code in ALL_ACTION_CODES},
            "sys": {code: "editable" for code in ALL_SYS_FIELDS},
        }
    actions: Dict[str, bool] = {}
    for code in ALL_ACTION_CODES:
        lvl = resolve_target_access(
            db, user=user, target_kind="action", target_code=code, ticket=ticket, default_level="editable"
        )
        actions[code] = lvl != "hidden"

    sys_map: Dict[str, str] = {}
    for code in ALL_SYS_FIELDS:
        sys_map[code] = resolve_target_access(
            db, user=user, target_kind="attribute", target_code=code, ticket=ticket, default_level="editable"
        )
    return {"actions": actions, "sys": sys_map}
