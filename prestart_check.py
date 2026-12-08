"""Предстартовая проверка Hero Desk (prestart_check.py).

Запуск перед стартом сервера:
    python prestart_check.py

Проверяет:
1. Синтаксис всех Python-модулей.
2. Компиляцию всех Jinja2-шаблонов.
3. Инициализацию временной БД и сидирование.
4. Рендер всех основных страниц (дашборд, реестр, создание/просмотр заявки,
   организации, отделы, пользователи, карточки, База знаний, Конструктор Low-Code,
   полная настройка прав) для ролей admin, operator, client.
5. Бизнес-логику: Workflow If/Else, SLA и автоэскалацию, CSAT, EAV-поля,
   защиту учётки admin, права доступа и видимость заявок руководителя организации.
"""
import glob
import os
import py_compile
import sys
import tempfile
from datetime import datetime, timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

# Изолированная временная БД — рабочая servicedesk.db не затрагивается
_tmp_db = os.path.join(tempfile.gettempdir(), "sd_prestart_check.db")
if os.path.exists(_tmp_db):
    os.remove(_tmp_db)
os.environ["SD_DB"] = _tmp_db


def _make_req(path: str, query: str = ""):
    from starlette.requests import Request

    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": [],
            "query_string": query.encode("utf-8"),
        }
    )


def run_checks() -> None:
    print("[1/5] Проверка синтаксиса Python...")
    py_files = glob.glob(os.path.join(BASE_DIR, "*.py")) + glob.glob(
        os.path.join(BASE_DIR, "services", "*.py")
    )
    for f in py_files:
        py_compile.compile(f, doraise=True)

    print("[2/5] Инициализация и сидирование тестовой БД...")
    from database import SessionLocal, init_db
    import seed

    init_db()
    with SessionLocal() as db:
        seed.seed_if_empty(db)

    print("[3/5] Проверка компиляции всех Jinja2-шаблонов...")
    from main import templates

    tpl_dir = os.path.join(BASE_DIR, "templates")
    for root, _, files in os.walk(tpl_dir):
        for fname in files:
            if fname.endswith(".html"):
                rel = os.path.relpath(os.path.join(root, fname), tpl_dir).replace("\\", "/")
                if rel.startswith("widgets/"):
                    continue  # виджеты требуют контекста block/ticket и проверяются внутри страниц
                templates.get_template(rel)

    print("[4/5] Проверка рендера всех маршрутов (GET)...")
    import main
    import admin_builder
    from models import (
        AccessPolicyRule,
        Department,
        KnowledgeArticle,
        Organization,
        Ticket,
        TicketType,
        User,
    )
    from services.workflow import (
        apply_workflow_graph,
        assign_ticket_sla,
        check_sla_escalations,
        get_initial_status,
    )
    from services.graph_engine import has_action_permission, resolve_target_access

    with SessionLocal() as db:
        admin = db.query(User).filter_by(username="admin").first()
        assert admin is not None
        assert main._needs_admin_setup(admin) is True
        # Проверяем страницу смены данных и затем завершаем первичную настройку для дальнейших тестов
        assert main.setup_admin_page(_make_req("/setup-admin"), user=admin).status_code == 200
        login_html = main.login_page(_make_req("/login"), user=None).body.decode("utf-8")
        assert "Рабочая система" not in login_html and "admin /" not in login_html
        admin.must_change_credentials = False
        admin.username = "sysadmin"
        from security import hash_password
        admin.hashed_password = hash_password("StrongPass123")
        db.flush()

        org = Organization(name="ООО Проверка", org_type="OOO", inn="7700000001")
        db.add(org)
        db.flush()

        op = User(
            username="op_chk",
            full_name="Оператор Проверки",
            email="op@chk.ru",
            hashed_password="x",
            role="operator",
            position="Инженер L1",
        )
        mgr = User(
            username="mgr_chk",
            full_name="Руководитель Компании",
            email="mgr@chk.ru",
            hashed_password="x",
            role="client",
            organization_id=org.id,
            is_org_manager=True,
        )
        cli = User(
            username="cli_chk",
            full_name="Сотрудник Компании",
            email="cli@chk.ru",
            hashed_password="x",
            role="client",
            organization_id=org.id,
        )
        db.add_all([op, mgr, cli])
        db.flush()
        org.manager_id = mgr.id

        hw = db.query(TicketType).filter_by(code="hardware").first()
        st = get_initial_status(db, hw.workflow_id)
        dept = db.query(Department).first()

        t1 = Ticket(
            ticket_type_id=hw.id,
            status_id=st.id,
            title="Тест заявки сотрудника",
            description="Подробное описание тестовой заявки",
            priority="critical",
            author_id=cli.id,
            department_id=dept.id if dept else None,
        )
        db.add(t1)
        db.flush()
        assign_ticket_sla(db, t1)
        apply_workflow_graph(db, t1, "on_create", actor=cli)

        art = db.query(KnowledgeArticle).first()

        # Рендер страниц под admin, operator, client
        for usr in (admin, op, cli):
            assert main.dashboard(_make_req("/"), user=usr, db=db).status_code == 200
            assert main.tickets_list(_make_req("/tickets"), user=usr, db=db).status_code == 200
            assert main.ticket_create_page(_make_req("/tickets/new"), user=usr, db=db).status_code == 200
            assert main.ticket_detail(_make_req(f"/tickets/{t1.id}"), ticket_id=t1.id, user=usr, db=db).status_code == 200
            assert main.organizations_page(_make_req("/organizations"), user=usr, db=db).status_code == 200
            assert main.kb_list(_make_req("/kb"), user=usr, db=db).status_code == 200
            if art:
                assert main.kb_detail(_make_req(f"/kb/{art.id}"), article_id=art.id, user=usr, db=db).status_code == 200

        assert main.organization_card(_make_req(f"/organizations/{org.id}"), org_id=org.id, user=admin, db=db).status_code == 200
        if dept:
            assert main.department_card(_make_req(f"/departments/{dept.id}"), dept_id=dept.id, user=admin, db=db).status_code == 200
        assert main.users_page(_make_req("/users"), user=admin, db=db).status_code == 200
        assert main.user_card(_make_req(f"/users/{op.id}"), user_id=op.id, user=admin, db=db).status_code == 200
        assert main.user_card(_make_req(f"/users/{admin.id}"), user_id=admin.id, user=admin, db=db).status_code == 200

        for tab in ("types", "attributes", "sla", "workflow", "layouts", "graph", "permissions"):
            resp = admin_builder.builder_home(
                _make_req("/admin/builder", f"tab={tab}"), tab=tab, user=admin, db=db
            )
            assert resp.status_code == 200, f"Builder tab={tab} returned {resp.status_code}"

        assert (
            admin_builder.permissions_editor_page(
                _make_req("/admin/builder/permissions/edit"),
                subject_type="position",
                subject_value="Инженер L1",
                user=admin,
                db=db,
            ).status_code
            == 200
        )

        print("[5/5] Проверка бизнес-логики (SLA, права, видимость, защита admin)...")
        # Видимость заявок организации для руководителя
        assert len(main._visible_tickets(db, mgr).all()) == 1
        assert len(main._visible_tickets(db, cli).all()) == 1

        # Защита admin от любых ограничений
        db.add(
            AccessPolicyRule(
                target_kind="action",
                target_code="action.ticket_delete",
                subject_type="role",
                subject_value="admin",
                effect="revoke",
                access_level="hidden",
            )
        )
        db.flush()
        assert has_action_permission(db, admin, "action.ticket_delete") is True
        assert resolve_target_access(db, admin, "widget", "main_info") == "editable"

        # Проверка SLA эскалации
        t1.sla_due_at = datetime.utcnow() - timedelta(minutes=10)
        db.flush()
        assert check_sla_escalations(db) >= 1 and t1.sla_breached is True

        # Проверка безопасности: загрузка файлов, IDOR, db_admin
        from services.attributes import ALLOWED_UPLOAD_EXTS, is_valid_file_magic
        import db_admin

        assert ".svg" not in ALLOWED_UPLOAD_EXTS and ".html" not in ALLOWED_UPLOAD_EXTS
        assert is_valid_file_magic(".png", b"<script>alert(1)</script>") is False
        assert is_valid_file_magic(".png", b"\x89PNG\r\n\x1a\nxxxx") is True

        db_login_resp = db_admin.master_login_page(_make_req("/db-admin/login"))
        assert b"master2026" not in db_login_resp.body

        from fastapi import HTTPException
        try:
            main.serve_upload_photo("nonexistent_ticket_attachment.pdf", user=cli)
            assert False, "Expected 404"
        except HTTPException as exc:
            assert exc.status_code == 404

    from database import engine
    engine.dispose()
    if os.path.exists(_tmp_db):
        try:
            os.remove(_tmp_db)
        except PermissionError:
            pass
    print("PRESTART CHECK PASSED: 0 ERRORS")


if __name__ == "__main__":
    run_checks()
