import os
import secrets

from flask import Flask, request, session, redirect, url_for
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from app.database import init_db


csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["120 per hour"],
    # Flask-Limiter reads RATELIMIT_STORAGE_URI from app.config at init time.
    storage_uri=None,
)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    environment = str(app.config.get("PHISHGUARD_ENV", "development")).lower()
    app.config["PHISHGUARD_ENV"] = environment

    if not app.config.get("SECRET_KEY"):
        if environment == "production":
            raise RuntimeError(
                "SECRET_KEY must be set when PHISHGUARD_ENV=production."
            )
        app.config["SECRET_KEY"] = secrets.token_hex(32)
        app.logger.warning(
            "SECRET_KEY is not configured; using a temporary development key. "
            "Set SECRET_KEY before production deployment."
        )

    if environment == "production":
        app.config["SESSION_COOKIE_SECURE"] = True
        storage_uri = str(app.config.get("RATELIMIT_STORAGE_URI", "")).strip()
        if not storage_uri or storage_uri.lower().startswith("memory://"):
            raise RuntimeError(
                "Production requires a persistent rate-limit backend. Set "
                "RATELIMIT_STORAGE_URI to a shared backend such as Redis."
            )

    if not app.config.get("AUTH_DISABLED", False):
        if not app.config.get("AUTH_USERNAME") or not app.config.get("AUTH_PASSWORD_HASH"):
            raise RuntimeError(
                "PhishGuard login is not configured. Set PHISHGUARD_USERNAME "
                "and PHISHGUARD_PASSWORD_HASH in the environment or .env file."
            )

    if app.config.get("TESTING") and test_config and "WTF_CSRF_ENABLED" not in test_config:
        app.config["WTF_CSRF_ENABLED"] = False

    database_dir = os.path.dirname(app.config["DATABASE"])
    if database_dir:
        os.makedirs(database_dir, exist_ok=True)

    csrf.init_app(app)
    limiter.init_app(app)

    @app.before_request
    def require_login():
        if app.config.get("AUTH_DISABLED", False):
            return None

        if request.endpoint in {"main.login", "main.health_check", "static"}:
            return None

        if session.get("authenticated") is not True:
            return redirect(url_for("main.login", next=request.full_path.rstrip("?")))
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
            "font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            "upgrade-insecure-requests"
        )
        if response.mimetype == "text/html":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    from app.routes import main
    app.register_blueprint(main)

    init_db(app)
    return app
