import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    PHISHGUARD_ENV = os.environ.get("PHISHGUARD_ENV", "development").lower()

    SECRET_KEY = os.environ.get("SECRET_KEY")
    AUTH_USERNAME = os.environ.get("PHISHGUARD_USERNAME")
    AUTH_PASSWORD_HASH = os.environ.get("PHISHGUARD_PASSWORD_HASH")
    AUTH_DISABLED = False

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024
    DATABASE = str(BASE_DIR / "instance" / "phishguard.db")

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = PHISHGUARD_ENV == "production"
    PERMANENT_SESSION_LIFETIME = 3600

    RATELIMIT_ENABLED = True
    RATELIMIT_HEADERS_ENABLED = True
    # Local development uses in-memory limits. Production must configure a
    # shared persistent backend, e.g. redis://localhost:6379/0.
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
