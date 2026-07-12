"""JWT issuance/verification and the FastAPI auth dependency.

Deliberately small: HS256 with a shared secret and a single demo admin. The seam
(``authenticate`` + ``require_user``) is where a real IdP/OAuth would slot in.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

from .config import GatewaySettings

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def create_token(settings: GatewaySettings, subject: str) -> str:
    expire = datetime.now(UTC) + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {"sub": subject, "exp": expire}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def authenticate(settings: GatewaySettings, username: str, password: str) -> bool:
    return username == settings.admin_username and password == settings.admin_password


def _settings(request: Request) -> GatewaySettings:
    return request.app.state.settings


def require_user(request: Request, token: str | None = Depends(oauth2_scheme)) -> str:
    """Verify the bearer token; return the subject or 401."""
    settings = _settings(request)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
    try:
        payload = jwt.decode(
            token, settings.jwt_secret, algorithms=[settings.jwt_algorithm]
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token") from exc
    return payload.get("sub", "unknown")


def verify_token_value(settings: GatewaySettings, token: str) -> bool:
    """Used by the WebSocket handler, which can't use Depends."""
    try:
        jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        return True
    except jwt.PyJWTError:
        return False
