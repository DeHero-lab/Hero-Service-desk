"""Хеширование паролей, подпись сессионной cookie и зависимости авторизации."""
import hashlib
import os
from types import SimpleNamespace
from typing import Optional

import bcrypt as _bcrypt
from fastapi import Depends, HTTPException, Request, status
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from database import get_db
from models import RoleDefinition, User

# passlib 1.7.4 ищет bcrypt.__about__.__version__, удалённый в bcrypt >= 4.1
if not hasattr(_bcrypt, "__about__"):
    _bcrypt.__about__ = SimpleNamespace(
        __version__=getattr(_bcrypt, "__version__", "4.2.1")
    )

_env_secret = os.getenv("SD_SECRET_KEY", "").strip()
if os.getenv("SD_ENV") == "production" and not _env_secret:
    raise RuntimeError("SD_SECRET_KEY должен быть задан в production-окружении")

SECRET_KEY = _env_secret or (
    "dev-" + hashlib.sha256(os.path.abspath(__file__).encode()).hexdigest()
)
SESSION_COOKIE = "sd_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 7  # 7 дней

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password[:72])


def verify_password(password: str, hashed: str) -> bool:
    try:
        return pwd_context.verify(password[:72], hashed)
    except Exception:
        return False


def authenticate(db: Session, username: str, password: str) -> Optional[User]:
    user = db.query(User).filter(User.username == username.strip().lower()).first()
    if user and verify_password(password, user.hashed_password):
        return user
    return None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        user_id = request.app.state.serializer.loads(token, max_age=SESSION_MAX_AGE)
    except Exception:
        return None
    if not isinstance(user_id, int):
        return None
    return db.get(User, user_id)


def require_user(user: Optional[User] = Depends(get_current_user)) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_307_TEMPORARY_REDIRECT,
            headers={"Location": "/login"},
        )
    return user


def require_staff(
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> User:
    if user.role in ("operator", "admin"):
        return user
    rdef = db.query(RoleDefinition).filter_by(code=user.role).first()
    if rdef and rdef.is_staff_role:
        return user
    raise HTTPException(status_code=403, detail="Недостаточно прав")


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Доступно только администратору")
    return user


def require_roles(*allowed_roles: str):
    def _dep(
        user: User = Depends(require_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user.role == "admin" or user.role in allowed_roles:
            return user
        if "staff" in allowed_roles:
            rdef = db.query(RoleDefinition).filter_by(code=user.role).first()
            if user.role == "operator" or (rdef and rdef.is_staff_role):
                return user
        raise HTTPException(status_code=403, detail="Недостаточно прав")

    return _dep
