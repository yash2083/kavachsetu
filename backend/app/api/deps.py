"""Errors, sessions, CSRF and role checks shared by every route."""

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, Header, Request
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db, utcnow
from ..models import LoginFailure, Membership, Organisation, User, UserSession
from ..store import audit

COOKIE = "kav_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_REVIEW = {"asset.review", "data.export", "evidence.read", "service.manage", "simulate"}
ROLES: dict[str, set[str]] = {
    "platform_admin": _REVIEW
    | {"scan.control", "scope.manage", "data.import", "audit.read", "emergency.stop", "emergency.release"}
    | {"finding.review", "vendor.review", "remediation.approve", "feed.manage"}
    | {"approval.request", "approval.approve", "approval.revoke"},
    "security_analyst": _REVIEW
    | {"scan.control", "data.import", "emergency.stop", "finding.review", "vendor.review"}
    | {"approval.request", "approval.revoke"},
    "vulnerability_manager": _REVIEW | {"finding.review", "remediation.approve", "feed.manage"},
    "third_party_analyst": _REVIEW | {"vendor.review"},
    "executive_reader": set(),
    "auditor": {"audit.read", "data.export"},
}

_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def not_found(what: str) -> ApiError:
    return ApiError(404, "NOT_FOUND", f"{what} was not found in this workspace")


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    return _hasher.hash(password)


def verify_password(user: User | None, password: str) -> bool:
    """Always performs one Argon2 verification so timing does not reveal whether a user exists."""
    try:
        _hasher.verify(user.password_hash if user else _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return user is not None and user.active


def check_throttle(db: Session, keys: list[str]) -> None:
    settings = get_settings()
    since = utcnow() - timedelta(seconds=settings.login_window_seconds)
    db.execute(delete(LoginFailure).where(LoginFailure.created_at < since))
    for key in keys:
        failures = db.scalar(select(func.count()).select_from(LoginFailure).where(LoginFailure.key == key)) or 0
        # One address may host several people, so it gets a higher ceiling than one account.
        limit = settings.login_max_failures * (4 if key.startswith("ip:") else 1)
        if failures >= limit:
            db.commit()
            raise ApiError(429, "LOGIN_THROTTLED", "Too many failed attempts. Try again in a few minutes.")


def record_failure(db: Session, keys: list[str]) -> None:
    db.add_all(LoginFailure(key=key) for key in keys)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User) -> tuple[str, UserSession]:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    db.execute(delete(UserSession).where(UserSession.expires_at < now))
    session = UserSession(
        user_id=user.id,
        token_hash=token_hash(token),
        csrf_token=secrets.token_urlsafe(24),
        expires_at=now + timedelta(hours=get_settings().session_hours),
        reauth_at=now,
    )
    db.add(session)
    return token, session


@dataclass
class Context:
    db: Session
    user: User
    session: UserSession
    correlation_id: str

    def can(self, permission: str) -> bool:
        return permission in ROLES.get(self.user.role, set())

    def audit(self, action: str, object_type: str, object_id: str, summary: str, **extra: str | None) -> None:
        audit(
            self.db,
            actor=self.user.username,
            action=action,
            object_type=object_type,
            object_id=object_id,
            summary=summary,
            correlation_id=self.correlation_id,
            **extra,  # type: ignore[arg-type]
        )


def context(request: Request, db: Session = Depends(get_db), x_csrf_token: str = Header(default="")) -> Context:
    token = request.cookies.get(COOKIE, "")
    session = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token))) if token else None
    user = db.get(User, session.user_id) if session else None
    if session is None or user is None or not user.active or session.expires_at <= utcnow():
        raise ApiError(401, "NOT_AUTHENTICATED", "Sign in to continue")
    if request.method not in SAFE_METHODS and not secrets.compare_digest(x_csrf_token, session.csrf_token):
        raise ApiError(403, "CSRF_REJECTED", "The request could not be verified. Reload the page and try again.")
    return Context(db, user, session, request.state.correlation_id)


def require(permission: str, *, recent_login: bool = False) -> Callable[..., Context]:
    def dependency(request: Request, ctx: Context = Depends(context)) -> Context:
        if not ctx.can(permission):
            ctx.audit(
                "access.denied", "route", request.url.path[:64], f"{ctx.user.role} lacks {permission}",
                outcome="denied",
            )  # fmt: skip
            ctx.db.commit()
            raise ApiError(403, "FORBIDDEN", f"Your role does not include the {permission} permission")
        if recent_login:
            limit = timedelta(minutes=get_settings().reauth_minutes)
            if ctx.session.reauth_at is None or utcnow() - ctx.session.reauth_at > limit:
                raise ApiError(403, "REAUTH_REQUIRED", "Confirm your password to make this change")
        return ctx

    return dependency


def member_org(organisation_id: str, ctx: Context) -> Organisation:
    """404 rather than 403, so workspace identifiers cannot be probed."""
    org = ctx.db.get(Organisation, organisation_id)
    if org is None or ctx.db.get(Membership, (ctx.user.id, organisation_id)) is None:
        raise not_found("Workspace")
    return org
