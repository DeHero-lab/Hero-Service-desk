"""Внутренняя панель управления базой данных (Мастер-админ).

Доступ защищён отдельным мастер-логином и мастер-паролем, настраиваемыми
через переменные окружения MASTER_DB_USER и MASTER_DB_PASS.
"""
import os
import secrets
import sqlite3
import time
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import inspect

from database import DB_PATH, engine
import seed

MASTER_DB_USER = os.getenv("MASTER_DB_USER", "dbadmin").strip()
MASTER_DB_PASS = os.getenv("MASTER_DB_PASS", "master2026").strip()

MASTER_COOKIE = "sd_master_db_session"
MASTER_SALT = "sd-master-db-salt-2026"
MASTER_MAX_AGE = 60 * 60 * 8  # 8 часов

router = APIRouter(prefix="/db-admin", tags=["DB Admin"])


def _get_serializer(request: Request) -> URLSafeTimedSerializer:
    from security import SECRET_KEY
    return URLSafeTimedSerializer(SECRET_KEY, salt=MASTER_SALT)


def is_master_authenticated(request: Request) -> bool:
    token = request.cookies.get(MASTER_COOKIE)
    if not token:
        return False
    serializer = _get_serializer(request)
    try:
        data = serializer.loads(token, max_age=MASTER_MAX_AGE)
        return data.get("user") == MASTER_DB_USER and data.get("is_master") is True
    except (BadSignature, SignatureExpired, Exception):
        return False


def require_master(request: Request):
    if not is_master_authenticated(request):
        loc = "/db-admin/login?msg=" + quote("Требуется мастер-авторизация") + "&type=warning"
        raise HTTPException(status_code=307, headers={"Location": loc})


def flash_redirect(url: str, msg: str = "", type_: str = "success") -> RedirectResponse:
    if not msg:
        return RedirectResponse(url, status_code=303)
    sep = "&" if "?" in url else "?"
    return RedirectResponse(f"{url}{sep}msg={quote(msg)}&type={type_}", status_code=303)


def get_sqlite_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_db_stats() -> Dict[str, Any]:
    file_exists = os.path.exists(DB_PATH)
    file_size_bytes = os.path.getsize(DB_PATH) if file_exists else 0
    file_size_mb = round(file_size_bytes / (1024 * 1024), 2)
    file_size_kb = round(file_size_bytes / 1024, 1)
    mod_time = datetime.fromtimestamp(os.path.getmtime(DB_PATH)) if file_exists else None

    with get_sqlite_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode")
        journal_mode = cursor.fetchone()[0]

        cursor.execute("PRAGMA foreign_keys")
        fk_status = "Включены (ON)" if cursor.fetchone()[0] == 1 else "Отключены (OFF)"

        cursor.execute("PRAGMA encoding")
        encoding = cursor.fetchone()[0]

        cursor.execute("PRAGMA integrity_check(1)")
        integrity = cursor.fetchone()[0]

    return {
        "db_path": DB_PATH,
        "db_filename": os.path.basename(DB_PATH),
        "file_size_mb": file_size_mb,
        "file_size_kb": file_size_kb,
        "mod_time": mod_time,
        "sqlite_version": sqlite3.sqlite_version,
        "journal_mode": journal_mode.upper(),
        "fk_status": fk_status,
        "encoding": encoding,
        "integrity": integrity,
    }


def get_all_tables_info() -> List[Dict[str, Any]]:
    inspector = inspect(engine)
    table_names = sorted(inspector.get_table_names())
    tables = []

    with get_sqlite_conn() as conn:
        cursor = conn.cursor()
        for name in table_names:
            cursor.execute(f'SELECT COUNT(*) FROM "{name}"')
            count = cursor.fetchone()[0]
            columns = inspector.get_columns(name)
            pk_cols = [c["name"] for c in columns if c.get("primary_key")]
            fk_list = inspector.get_foreign_keys(name)
            tables.append({
                "name": name,
                "row_count": count,
                "column_count": len(columns),
                "primary_keys": pk_cols,
                "foreign_keys_count": len(fk_list),
            })
    return tables



# Авторизация мастера

@router.get("/login")
def master_login_page(request: Request):
    if is_master_authenticated(request):
        return RedirectResponse("/db-admin", status_code=303)

    from main import templates
    return templates.TemplateResponse(
        "db_admin/login.html",
        {
            "request": request,
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "danger"),
        }
    )


@router.post("/login")
def master_login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    ok_user = secrets.compare_digest(username.strip(), MASTER_DB_USER)
    ok_pass = secrets.compare_digest(password, MASTER_DB_PASS)
    if MASTER_DB_USER and MASTER_DB_PASS and ok_user and ok_pass:
        serializer = _get_serializer(request)
        token = serializer.dumps({"user": MASTER_DB_USER, "is_master": True})
        response = RedirectResponse("/db-admin", status_code=303)
        response.set_cookie(
            MASTER_COOKIE,
            token,
            max_age=MASTER_MAX_AGE,
            httponly=True,
            samesite="lax",
            secure=(os.getenv("SD_HTTPS", "0") == "1"),
        )
        return response

    return flash_redirect("/db-admin/login", "Неверный мастер-логин или мастер-пароль", "danger")


@router.get("/logout")
def master_logout():
    response = RedirectResponse("/db-admin/login", status_code=303)
    response.delete_cookie(MASTER_COOKIE)
    return response


# Главная панель БД

@router.get("")
@router.get("/")
def master_dashboard(request: Request):
    require_master(request)
    from main import templates

    stats = get_db_stats()
    tables = get_all_tables_info()
    total_rows = sum(t["row_count"] for t in tables)

    return templates.TemplateResponse(
        "db_admin/dashboard.html",
        {
            "request": request,
            "stats": stats,
            "tables": tables,
            "total_rows": total_rows,
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "success"),
            "active_tab": "dashboard",
        }
    )


# Просмотр и управление таблицей

@router.get("/table/{table_name}")
def view_table(
    request: Request,
    table_name: str,
    page: int = 1,
    limit: int = 25,
    sort_by: Optional[str] = None,
    order: str = "asc",
    q: str = "",
):
    require_master(request)
    from main import templates

    inspector = inspect(engine)
    available_tables = inspector.get_table_names()
    if table_name not in available_tables:
        return flash_redirect("/db-admin", f"Таблица «{table_name}» не найдена", "danger")

    columns = inspector.get_columns(table_name)
    column_names = [col["name"] for col in columns]
    pk_cols = [col["name"] for col in columns if col.get("primary_key")]
    fk_list = inspector.get_foreign_keys(table_name)

    if sort_by and sort_by not in column_names:
        sort_by = None
    if not sort_by:
        sort_by = pk_cols[0] if pk_cols else column_names[0]
    order = "desc" if order.lower() == "desc" else "asc"

    page = max(1, page)
    offset = (page - 1) * limit

    where_clauses = []
    params: List[Any] = []
    if q.strip():
        q_val = f"%{q.strip()}%"
        sub_clauses = []
        for c in column_names:
            sub_clauses.append(f'CAST("{c}" AS TEXT) LIKE ?')
            params.append(q_val)
        where_clauses.append("(" + " OR ".join(sub_clauses) + ")")

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    with get_sqlite_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(f'SELECT COUNT(*) FROM "{table_name}" {where_sql}', params)
        total_rows = cursor.fetchone()[0]

        data_sql = f'SELECT * FROM "{table_name}" {where_sql} ORDER BY "{sort_by}" {order.upper()} LIMIT ? OFFSET ?'
        data_params = params + [limit, offset]
        cursor.execute(data_sql, data_params)
        raw_rows = cursor.fetchall()

    rows = [dict(r) for r in raw_rows]
    total_pages = max(1, (total_rows + limit - 1) // limit)

    return templates.TemplateResponse(
        "db_admin/table.html",
        {
            "request": request,
            "table_name": table_name,
            "columns": columns,
            "pk_cols": pk_cols,
            "fk_list": fk_list,
            "rows": rows,
            "page": page,
            "limit": limit,
            "total_rows": total_rows,
            "total_pages": total_pages,
            "sort_by": sort_by,
            "order": order,
            "q": q,
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "success"),
            "active_tab": "table",
        }
    )


@router.post("/table/{table_name}/row-create")
async def create_row(request: Request, table_name: str):
    require_master(request)
    form_data = await request.form()

    inspector = inspect(engine)
    if table_name not in inspector.get_table_names():
        return flash_redirect("/db-admin", f"Таблица «{table_name}» не существует", "danger")

    columns = inspector.get_columns(table_name)
    insert_cols = []
    insert_vals = []
    placeholders = []

    for col in columns:
        col_name = col["name"]
        is_pk = col.get("primary_key")
        val = form_data.get(col_name)

        if is_pk and (val is None or str(val).strip() == ""):
            continue

        if val is not None:
            val_str = str(val).strip()
            if val_str == "" and col.get("nullable", True):
                val_to_insert = None
            else:
                if "bool" in str(col["type"]).lower():
                    val_to_insert = 1 if val_str in ("1", "true", "True", "on") else 0
                else:
                    val_to_insert = val_str

            insert_cols.append(f'"{col_name}"')
            insert_vals.append(val_to_insert)
            placeholders.append("?")

    if not insert_cols:
        return flash_redirect(f"/db-admin/table/{table_name}", "Не переданы поля для создания", "danger")

    sql = f'INSERT INTO "{table_name}" ({", ".join(insert_cols)}) VALUES ({", ".join(placeholders)})'
    try:
        with get_sqlite_conn() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, insert_vals)
            conn.commit()
            new_id = cursor.lastrowid
        return flash_redirect(f"/db-admin/table/{table_name}", f"Запись успешно создана (ID: {new_id})")
    except Exception as e:
        return flash_redirect(f"/db-admin/table/{table_name}", f"Ошибка создания: {str(e)}", "danger")


# Редактирование записи

@router.get("/table/{table_name}/row-edit")
def edit_row_page(request: Request, table_name: str):
    require_master(request)
    from main import templates

    inspector = inspect(engine)
    if table_name not in inspector.get_table_names():
        return flash_redirect("/db-admin", "Таблица не найдена", "danger")

    columns = inspector.get_columns(table_name)
    pk_cols = [c["name"] for c in columns if c.get("primary_key")]
    if not pk_cols:
        return flash_redirect(f"/db-admin/table/{table_name}", "У таблицы нет первичного ключа для редактирования", "danger")

    pk_values = {}
    where_parts = []
    params = []
    for pk in pk_cols:
        val = request.query_params.get(pk)
        if val is None:
            return flash_redirect(f"/db-admin/table/{table_name}", f"Не передан первичный ключ «{pk}»", "danger")
        pk_values[pk] = val
        where_parts.append(f'"{pk}" = ?')
        params.append(val)

    with get_sqlite_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(f'SELECT * FROM "{table_name}" WHERE {" AND ".join(where_parts)}', params)
        row = cursor.fetchone()

    if not row:
        return flash_redirect(f"/db-admin/table/{table_name}", "Запись не найдена в базе", "danger")

    return templates.TemplateResponse(
        "db_admin/row_edit.html",
        {
            "request": request,
            "table_name": table_name,
            "columns": columns,
            "pk_cols": pk_cols,
            "pk_values": pk_values,
            "row": dict(row),
            "msg": request.query_params.get("msg"),
            "msg_type": request.query_params.get("type", "success"),
            "active_tab": "table",
        }
    )


@router.post("/table/{table_name}/row-update")
async def update_row(request: Request, table_name: str):
    require_master(request)
    form_data = await request.form()

    inspector = inspect(engine)
    columns = inspector.get_columns(table_name)
    pk_cols = [c["name"] for c in columns if c.get("primary_key")]

    where_parts = []
    params = []
    for pk in pk_cols:
        orig_val = form_data.get(f"_pk_orig_{pk}")
        if orig_val is None:
            return flash_redirect(f"/db-admin/table/{table_name}", f"Отсутствует ключ {pk}", "danger")
        where_parts.append(f'"{pk}" = ?')
        params.append(orig_val)

    update_parts = []
    update_vals = []
    for col in columns:
        col_name = col["name"]
        if col_name in form_data:
            val = form_data.get(col_name)
            val_str = str(val).strip()
            if val_str == "" and col.get("nullable", True):
                val_to_save = None
            else:
                if "bool" in str(col["type"]).lower():
                    val_to_save = 1 if val_str in ("1", "true", "True", "on") else 0
                else:
                    val_to_save = val_str
            update_parts.append(f'"{col_name}" = ?')
            update_vals.append(val_to_save)

    if not update_parts:
        return flash_redirect(f"/db-admin/table/{table_name}", "Нет данных для обновления", "secondary")

    sql = f'UPDATE "{table_name}" SET {", ".join(update_parts)} WHERE {" AND ".join(where_parts)}'
    try:
        with get_sqlite_conn() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, update_vals + params)
            conn.commit()
        return flash_redirect(f"/db-admin/table/{table_name}", "Запись успешно обновлена")
    except Exception as e:
        return flash_redirect(f"/db-admin/table/{table_name}", f"Ошибка обновления: {str(e)}", "danger")


# Удаление записи и очистка таблицы

@router.post("/table/{table_name}/row-delete")
async def delete_row(request: Request, table_name: str):
    require_master(request)
    form_data = await request.form()

    inspector = inspect(engine)
    columns = inspector.get_columns(table_name)
    pk_cols = [c["name"] for c in columns if c.get("primary_key")]
    if not pk_cols:
        return flash_redirect(f"/db-admin/table/{table_name}", "У таблицы нет первичного ключа", "danger")

    where_parts = []
    params = []
    for pk in pk_cols:
        val = form_data.get(pk)
        if val is None:
            return flash_redirect(f"/db-admin/table/{table_name}", f"Не передан ключ {pk}", "danger")
        where_parts.append(f'"{pk}" = ?')
        params.append(val)

    sql = f'DELETE FROM "{table_name}" WHERE {" AND ".join(where_parts)}'
    try:
        with get_sqlite_conn() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, params)
            conn.commit()
        return flash_redirect(f"/db-admin/table/{table_name}", "Запись успешно удалена")
    except Exception as e:
        return flash_redirect(f"/db-admin/table/{table_name}", f"Ошибка удаления: {str(e)}", "danger")


@router.post("/table/{table_name}/clear")
def clear_table(request: Request, table_name: str):
    require_master(request)
    inspector = inspect(engine)
    if table_name not in inspector.get_table_names():
        return flash_redirect("/db-admin", "Таблица не найдена", "danger")

    try:
        with get_sqlite_conn() as conn:
            cursor = conn.cursor()
            cursor.execute(f'DELETE FROM "{table_name}"')
            conn.commit()
        return flash_redirect(f"/db-admin/table/{table_name}", f"Все записи из таблицы «{table_name}» удалены")
    except Exception as e:
        return flash_redirect(f"/db-admin/table/{table_name}", f"Ошибка очистки: {str(e)}", "danger")


# SQL Консоль

@router.get("/sql")
def sql_console_page(request: Request):
    require_master(request)
    from main import templates

    return templates.TemplateResponse(
        "db_admin/sql.html",
        {
            "request": request,
            "query": request.query_params.get("q", "SELECT * FROM users LIMIT 10;"),
            "result_rows": None,
            "columns": None,
            "affected": None,
            "exec_time_ms": None,
            "error": None,
            "active_tab": "sql",
        }
    )


@router.post("/sql")
def execute_sql(request: Request, query: str = Form(...)):
    require_master(request)
    from main import templates

    query_str = query.strip()
    if not query_str:
        return flash_redirect("/db-admin/sql", "Запрос не может быть пустым", "danger")

    low = query_str.lower()
    is_select = low.startswith("select") or low.startswith("pragma") or low.startswith("explain")

    start_time = time.perf_counter()
    result_rows = None
    columns = None
    affected = None
    error = None

    try:
        with get_sqlite_conn() as conn:
            cursor = conn.cursor()
            cursor.execute(query_str)
            if is_select:
                raw_rows = cursor.fetchall()
                if cursor.description:
                    columns = [d[0] for d in cursor.description]
                    result_rows = [dict(r) for r in raw_rows]
                else:
                    columns = []
                    result_rows = []
            else:
                conn.commit()
                affected = cursor.rowcount
    except Exception as e:
        error = str(e)

    exec_time_ms = round((time.perf_counter() - start_time) * 1000, 2)

    return templates.TemplateResponse(
        "db_admin/sql.html",
        {
            "request": request,
            "query": query_str,
            "result_rows": result_rows,
            "columns": columns,
            "affected": affected,
            "exec_time_ms": exec_time_ms,
            "error": error,
            "active_tab": "sql",
        }
    )


# Резервная копия и обслуживание

@router.get("/backup")
def download_backup(request: Request):
    require_master(request)
    if not os.path.exists(DB_PATH):
        raise HTTPException(status_code=404, detail="Файл базы данных не найден")

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"backup_{os.path.basename(DB_PATH).replace('.db', '')}_{timestamp}.db"

    return FileResponse(
        path=DB_PATH,
        filename=filename,
        media_type="application/x-sqlite3",
    )


@router.post("/maintenance/vacuum")
def maintenance_vacuum(request: Request):
    require_master(request)
    try:
        with get_sqlite_conn() as conn:
            conn.execute("VACUUM")
            conn.execute("ANALYZE")
        return flash_redirect("/db-admin", "Оптимизация базы (VACUUM + ANALYZE) успешно завершена")
    except Exception as e:
        return flash_redirect("/db-admin", f"Ошибка оптимизации: {str(e)}", "danger")


@router.post("/maintenance/reset-seed")
def reset_seed_data(request: Request):
    require_master(request)
    from database import Base, engine, SessionLocal
    import models  # noqa: F401

    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)

        with SessionLocal() as session:
            seed.seed_if_empty(session)

        return flash_redirect("/db-admin", "База данных пересоздана (учетная запись admin/admin)")
    except Exception as e:
        return flash_redirect("/db-admin", f"Ошибка сброса базы: {str(e)}", "danger")

