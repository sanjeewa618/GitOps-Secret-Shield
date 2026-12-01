"""
JWT Authentication, Multi-User Store & Role-Based Authorization
Phase 2 & Phase 5: GitOps Secret Shield

Roles:
  - admin    : Full platform administration
  - developer: Multi-user repository owner (tenant-isolated to own repositories/incidents/scans)

Token endpoint:  POST /api/v1/auth/token
Signup endpoint: POST /api/v1/auth/register
"""

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import SessionLocal, get_db
from app.models.user import User

logger = logging.getLogger(__name__)

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "CHANGE_ME_IN_PRODUCTION_JWT_SECRET")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)


class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    role: str
    username: str


class TokenData(BaseModel):
    user_id: Optional[int] = None
    username: Optional[str] = None
    role: Optional[str] = None


class UserInDB(BaseModel):
    id: int
    username: str
    email: Optional[str] = None
    email_verified: bool = False
    role: str
    disabled: bool


def hash_password(raw_password: str) -> str:
    return pwd_context.hash(raw_password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def ensure_default_users(db: Session) -> None:
    """Idempotently seed default local dev/test admin & developer accounts into PostgreSQL."""
    defaults = [
        (
            "admin",
            "admin@secretshield.local",
            os.getenv("ADMIN_PASSWORD", "AdminSecret123!"),
            "admin",
        ),
        (
            "developer",
            "developer@secretshield.local",
            os.getenv("DEV_PASSWORD", "DevPassword456!"),
            "developer",
        ),
    ]
    changed = False
    for uname, email, raw_pw, role in defaults:
        existing = db.scalars(select(User).where(User.username == uname)).first()
        if not existing:
            db.add(
                User(
                    username=uname,
                    email=email,
                    hashed_password=pwd_context.hash(raw_pw),
                    role=role,
                    is_active=True,
                )
            )
            changed = True
    if changed:
        db.commit()


def _to_user_schema(u: User) -> UserInDB:
    return UserInDB(
        id=u.id,
        username=u.username,
        email=u.email,
        email_verified=bool(getattr(u, "email_verified", False)),
        role=u.role,
        disabled=not u.is_active,
    )


def get_user_by_identifier(identifier: str, db: Session) -> Optional[User]:
    """Find user by exact username OR case-insensitive email."""
    ident = (identifier or "").strip()
    if "@" in ident:
        return db.scalars(select(User).where(User.email == ident.lower())).first()
    return db.scalars(select(User).where(User.username == ident)).first()


def get_user(username: str, db: Optional[Session] = None) -> Optional[UserInDB]:
    if db is not None:
        ensure_default_users(db)
        u = db.scalars(select(User).where(User.username == username)).first()
        return _to_user_schema(u) if u else None
    with SessionLocal() as session:
        ensure_default_users(session)
        u = session.scalars(select(User).where(User.username == username)).first()
        return _to_user_schema(u) if u else None


def authenticate_user(username: str, password: str, db: Optional[Session] = None) -> Optional[UserInDB]:
    def _auth(session: Session) -> Optional[UserInDB]:
        ensure_default_users(session)
        u = get_user_by_identifier(username, session)
        if not u or not verify_password(password, u.hashed_password):
            return None
        return _to_user_schema(u)

    if db is not None:
        return _auth(db)
    with SessionLocal() as session:
        return _auth(session)


def register_user(
    db: Session,
    username: str,
    email: Optional[str],
    password: str,
    *,
    password_already_hashed: bool = False,
    email_verified: bool = False,
) -> UserInDB:
    ensure_default_users(db)
    existing = db.scalars(select(User).where(User.username == username)).first()
    if existing:
        raise ValueError(f"Username '{username}' is already registered.")
    normalized_email = email.strip().lower() if email else None
    if normalized_email:
        if "@" not in normalized_email:
            raise ValueError("Invalid email address: '@' symbol is required.")
        existing_email = db.scalars(select(User).where(User.email == normalized_email)).first()
        if existing_email:
            raise ValueError(f"Email '{normalized_email}' is already registered.")
    user = User(
        username=username,
        email=normalized_email,
        email_verified=email_verified,
        hashed_password=password if password_already_hashed else pwd_context.hash(password),
        role="developer",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    logger.info(f"[Auth] Registered new user '{username}' (id={user.id}, verified={email_verified})")
    return _to_user_schema(user)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> UserInDB:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        username: str = payload.get("sub", "")
        if not username:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = get_user(username, db=db)
    if not user or user.disabled:
        raise credentials_exception
    return user


async def get_optional_current_user(
    token: Optional[str] = Depends(oauth2_scheme_optional),
    db: Session = Depends(get_db),
) -> Optional[UserInDB]:
    """Return authenticated user if Bearer token is supplied; None if unauthenticated."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        username: str = payload.get("sub", "")
        if not username:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired authentication token.")

    user = get_user(username, db=db)
    if not user or user.disabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found.")
    return user


async def require_admin(current_user: UserInDB = Depends(get_current_user)) -> UserInDB:
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required for this operation.",
        )
    return current_user


async def require_developer(current_user: UserInDB = Depends(get_current_user)) -> UserInDB:
    if current_user.role not in ("admin", "developer"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer or Admin role required.",
        )
    return current_user


async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    user = authenticate_user(form_data.username, form_data.password, db=db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    expire = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    token = create_access_token(
        data={"sub": user.username, "role": user.role, "uid": user.id},
        expires_delta=expire,
    )
    logger.info(f"[Auth] Token issued for user '{user.username}' (role={user.role})")
    return Token(
        access_token=token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        role=user.role,
        username=user.username,
    )
