"""Configuration for CyberSentinel GRC (supports local SQLite & Docker PostgreSQL + Keycloak)."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("CYBERSENTINEL_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
EVIDENCE_DIR = DATA_DIR / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_SQLITE = f"sqlite:///{(DATA_DIR / 'cybersentinel.db').as_posix()}"
DATABASE_URL = os.getenv("DATABASE_URL", DEFAULT_SQLITE)

SECRET_KEY = os.getenv("CYBERSENTINEL_SECRET_KEY", "cybersentinel-local-dev-secret-rotate-in-prod")
AUTH_MODE = os.getenv("CYBERSENTINEL_AUTH_MODE", "hybrid")  # hybrid | local | keycloak
KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://localhost:8080")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "cybersentinel")
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "cybersentinel-web")

FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
DEFAULT_LAB_TARGET = os.getenv("CYBERSENTINEL_LAB_TARGET", "http://127.0.0.1:8099")

# Sarvam AI Configuration (https://docs.sarvam.ai)
SARVAM_API_KEY = os.getenv("SARVAM_API_KEY", "")
SARVAM_BASE_URL = os.getenv("SARVAM_BASE_URL", "https://api.sarvam.ai").rstrip("/")
SARVAM_CHAT_MODEL = os.getenv("SARVAM_CHAT_MODEL", "sarvam-105b")
