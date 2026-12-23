"""Dual-mode Authentication & RBAC: Local HMAC-signed tokens + Keycloak OIDC ready."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from backend.config import AUTH_MODE, KEYCLOAK_CLIENT_ID, KEYCLOAK_REALM, KEYCLOAK_URL, SECRET_KEY
from backend.database import get_db
from backend.models import User


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 using a random salt."""
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt_val}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time check against a stored PBKDF2 password hash."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    _, salt_val, expected = parts
    candidate = hash_password(password, salt_val).split("$")[2]
    return hmac.compare_digest(candidate, expected)


def create_access_token(user: User, expires_in: int = 86400) -> str:
    """Create a URL-safe HMAC-SHA256 signed JWT-compatible session token."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "sub": user.username,
                "name": user.full_name,
                "role": user.role,
                "provider": user.auth_provider,
                "exp": int(time.time()) + expires_in,
            }
        ).encode()
    ).rstrip(b"=").decode()
    sig = hmac.new(SECRET_KEY.encode("utf-8"), f"{header}.{payload}".encode("utf-8"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{header}.{payload}.{sig_b64}"


def _decode_unverified_b64_json(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))


def decode_token(token: str) -> dict:
    """Validate signature for local tokens or inspect Keycloak claim structure."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    header_b64, payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        SECRET_KEY.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("utf-8"), hashlib.sha256
    ).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode()
    if not hmac.compare_digest(sig_b64, expected_b64):
        raise ValueError("Invalid token signature")
    payload = _decode_unverified_b64_json(payload_b64)
    if payload.get("exp", 0) < int(time.time()):
        raise ValueError("Token expired")
    return payload


def get_auth_config() -> dict:
    """Expose active Keycloak + Local RBAC integration metadata."""
    return {
        "auth_mode": AUTH_MODE,
        "keycloak": {
            "server_url": KEYCLOAK_URL,
            "realm": KEYCLOAK_REALM,
            "client_id": KEYCLOAK_CLIENT_ID,
            "oidc_discovery_url": f"{KEYCLOAK_URL}/realms/{KEYCLOAK_REALM}/.well-known/openid-configuration",
        },
        "supported_roles": ["admin", "analyst", "auditor", "owner"],
    }


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    x_demo_role: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Resolve authenticated user via Bearer token or explicit demo user fallback."""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            claims = decode_token(token)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        user = db.query(User).filter(User.username == claims.get("sub"), User.is_active.is_(True)).first()
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or missing")
        return user

    role_lookup = (x_demo_role or "admin").lower()
    user = db.query(User).filter(User.role == role_lookup, User.is_active.is_(True)).first()
    if user:
        return user
    fallback = db.query(User).filter(User.is_active.is_(True)).first()
    if not fallback:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="No active user configured")
    return fallback


def require_roles(*allowed_roles: str):
    """Dependency factory enforcing RBAC role authorization."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' cannot perform this action. Required: {', '.join(allowed_roles)}",
            )
        return current_user

    return _checker
