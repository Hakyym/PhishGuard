import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    # Set SECRET_KEY in the environment for persistent sessions and CSRF tokens.
    # The application factory supplies an ephemeral key only in development.
    SECRET_KEY = os.environ.get("SECRET_KEY")

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024
    DATABASE = str(BASE_DIR / "instance" / "phishguard.db")

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("PHISHGUARD_ENV", "development").lower() == "production"

    PERMANENT_SESSION_LIFETIME = 3600
