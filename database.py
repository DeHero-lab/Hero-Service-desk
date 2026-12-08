"""Настройка подключения к SQLite и фабрики сессий SQLAlchemy."""
import os

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")

# Файл БД по умолчанию servicedesk.db
_db_name = os.getenv("SD_DB", "servicedesk.db")
DB_PATH = _db_name if os.path.isabs(_db_name) else os.path.join(BASE_DIR, _db_name)
SQLALCHEMY_DATABASE_URL = "sqlite:///" + DB_PATH

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    future=True,
)


@event.listens_for(engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
    """Включаем поддержку внешних ключей (в SQLite по умолчанию отключена)."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def _upgrade_legacy_schema_if_needed() -> None:
    """Мягкое обновление старой схемы БД до новой Low-Code структуры без потери пользователей."""
    inspector = inspect(engine)
    table_names = set(inspector.get_table_names())
    if "tickets" not in table_names:
        return

    ticket_cols = {c["name"] for c in inspector.get_columns("tickets")}
    if "ticket_type_id" in ticket_cols:
        return  # уже новая схема

    saved_users = []
    with engine.begin() as conn:
        if "users" in table_names:
            rows = conn.execute(
                text(
                    "SELECT id, username, full_name, email, hashed_password, role, department, created_at FROM users"
                )
            ).fetchall()
            saved_users = [dict(r._mapping) for r in rows]

        conn.execute(text("PRAGMA foreign_keys=OFF"))
        for tbl in ("audit_logs", "comments", "tickets", "users"):
            if tbl in table_names:
                conn.execute(text(f'DROP TABLE IF EXISTS "{tbl}"'))
        conn.execute(text("PRAGMA foreign_keys=ON"))

    Base.metadata.create_all(bind=engine)
    _ensure_incremental_columns()


def _ensure_incremental_columns() -> None:
    """Мягко добавляет новые колонки в существующие SQLite-таблицы без потери данных."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    alter_statements = []

    if "departments" in tables:
        dept_cols = {c["name"] for c in inspector.get_columns("departments")}
        if "manager_id" not in dept_cols:
            alter_statements.append("ALTER TABLE departments ADD COLUMN manager_id INTEGER")
        if "photo_filename" not in dept_cols:
            alter_statements.append("ALTER TABLE departments ADD COLUMN photo_filename VARCHAR(255)")

    if "organizations" in tables:
        org_cols = {c["name"] for c in inspector.get_columns("organizations")}
        if "photo_filename" not in org_cols:
            alter_statements.append("ALTER TABLE organizations ADD COLUMN photo_filename VARCHAR(255)")

    if "attribute_definitions" in tables:
        attr_cols = {c["name"] for c in inspector.get_columns("attribute_definitions")}
        if "entity_kind" not in attr_cols:
            alter_statements.append("ALTER TABLE attribute_definitions ADD COLUMN entity_kind VARCHAR(20) NOT NULL DEFAULT 'ticket'")

    if "tickets" in tables:
        t_cols = {c["name"] for c in inspector.get_columns("tickets")}
        if "sla_due_at" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN sla_due_at DATETIME")
        if "sla_breached" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN sla_breached BOOLEAN NOT NULL DEFAULT 0")
        if "csat_rating" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN csat_rating INTEGER")
        if "csat_comment" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN csat_comment VARCHAR(300)")

    if "users" in tables:
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "organization_id" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN organization_id INTEGER")
        if "is_org_manager" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN is_org_manager BOOLEAN NOT NULL DEFAULT 0")
        if "phone" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN phone VARCHAR(40)")
        if "position" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN position VARCHAR(120)")
        if "must_change_credentials" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN must_change_credentials BOOLEAN NOT NULL DEFAULT 0")

    if alter_statements:
        with engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))

    if saved_users:
        with engine.begin() as conn:
            for u in saved_users:
                conn.execute(
                    text(
                        """
                        INSERT INTO users (id, username, full_name, email, hashed_password, role, department, department_id, created_at)
                        VALUES (:id, :username, :full_name, :email, :hashed_password, :role, :department, NULL, :created_at)
                        """
                    ),
                    u,
                )


def init_db() -> None:
    """Создание всех таблиц по метаданным моделей."""
    import models  # noqa: F401  (нужно для регистрации моделей в metadata)

    os.makedirs(UPLOADS_DIR, exist_ok=True)
    _upgrade_legacy_schema_if_needed()
    Base.metadata.create_all(bind=engine)
    _ensure_incremental_columns()


def _ensure_incremental_columns() -> None:
    """Мягко добавляет новые колонки в существующие SQLite-таблицы без потери данных."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    alter_statements = []

    if "departments" in tables:
        dept_cols = {c["name"] for c in inspector.get_columns("departments")}
        if "manager_id" not in dept_cols:
            alter_statements.append("ALTER TABLE departments ADD COLUMN manager_id INTEGER")
        if "photo_filename" not in dept_cols:
            alter_statements.append("ALTER TABLE departments ADD COLUMN photo_filename VARCHAR(255)")

    if "organizations" in tables:
        org_cols = {c["name"] for c in inspector.get_columns("organizations")}
        if "photo_filename" not in org_cols:
            alter_statements.append("ALTER TABLE organizations ADD COLUMN photo_filename VARCHAR(255)")

    if "attribute_definitions" in tables:
        attr_cols = {c["name"] for c in inspector.get_columns("attribute_definitions")}
        if "entity_kind" not in attr_cols:
            alter_statements.append("ALTER TABLE attribute_definitions ADD COLUMN entity_kind VARCHAR(20) NOT NULL DEFAULT 'ticket'")

    if "tickets" in tables:
        t_cols = {c["name"] for c in inspector.get_columns("tickets")}
        if "sla_due_at" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN sla_due_at DATETIME")
        if "sla_breached" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN sla_breached BOOLEAN NOT NULL DEFAULT 0")
        if "csat_rating" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN csat_rating INTEGER")
        if "csat_comment" not in t_cols:
            alter_statements.append("ALTER TABLE tickets ADD COLUMN csat_comment VARCHAR(300)")

    if "users" in tables:
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "organization_id" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN organization_id INTEGER")
        if "is_org_manager" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN is_org_manager BOOLEAN NOT NULL DEFAULT 0")
        if "phone" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN phone VARCHAR(40)")
        if "position" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN position VARCHAR(120)")
        if "must_change_credentials" not in user_cols:
            alter_statements.append("ALTER TABLE users ADD COLUMN must_change_credentials BOOLEAN NOT NULL DEFAULT 0")

    if alter_statements:
        with engine.begin() as conn:
            for stmt in alter_statements:
                conn.execute(text(stmt))


def get_db():
    """FastAPI-зависимость: сессия БД на один запрос."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
