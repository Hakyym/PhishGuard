import os
import secrets

from flask import Flask, request
from flask_wtf.csrf import CSRFProtect

from config import Config
from app.database import init_db


csrf = CSRFProtect()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    environment = os.environ.get("PHISHGUARD_ENV", "development").lower()
    if not app.config.get("SECRET_KEY"):
        if environment == "production":
            raise RuntimeError(
                "SECRET_KEY must be set in the environment when PHISHGUARD_ENV=production."
            )
        # Development-only fallback: unpredictable and regenerated each launch.
        app.config["SECRET_KEY"] = secrets.token_hex(32)
        app.logger.warning(
            "SECRET_KEY is not configured; using a temporary development key. "
            "Set SECRET_KEY before production deployment."
        )

    # Preserve existing route tests that use TESTING=True. CSRF can be explicitly
    # enabled in security tests by passing WTF_CSRF_ENABLED=True.
    if app.config.get("TESTING") and test_config and "WTF_CSRF_ENABLED" not in test_config:
        app.config["WTF_CSRF_ENABLED"] = False

    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)

    csrf.init_app(app)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self' https: data:; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
            "object-src 'none'; upgrade-insecure-requests"
        )
        response.headers.setdefault("Cache-Control", "no-store") if request_is_sensitive(response) else None
        return response

    from app.routes import main
    app.register_blueprint(main)

    init_db(app)
    return app


def request_is_sensitive(response):
    # Avoid caching pages containing CSRF tokens or analysis/history data.
    return response.mimetype == "text/html"
