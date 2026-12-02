import unittest
from unittest.mock import patch

from app import create_app, limiter
from config import Config


class TestProductionConfiguration(unittest.TestCase):
    def test_production_requires_secret_key(self):
        with patch.object(Config, "SECRET_KEY", None):
            with self.assertRaisesRegex(RuntimeError, "SECRET_KEY must be set"):
                create_app({
                    "PHISHGUARD_ENV": "production",
                    "AUTH_USERNAME": "admin",
                    "AUTH_PASSWORD_HASH": "test-hash",
                    "RATELIMIT_STORAGE_URI": "redis://localhost:6379/0",
                })

    def test_production_rejects_in_memory_rate_limit_storage(self):
        with self.assertRaisesRegex(RuntimeError, "persistent rate-limit backend"):
            create_app({
                "PHISHGUARD_ENV": "production",
                "SECRET_KEY": "production-test-secret",
                "AUTH_USERNAME": "admin",
                "AUTH_PASSWORD_HASH": "test-hash",
                "RATELIMIT_STORAGE_URI": "memory://",
            })

    def test_production_enables_secure_session_cookie(self):
        # This test checks application configuration, not Redis connectivity.
        # Mock limiter initialization so the test does not require the optional
        # Redis Python client or a running Redis server.
        with patch.object(limiter, "init_app"):
            app = create_app({
                "TESTING": True,
                "PHISHGUARD_ENV": "production",
                "SECRET_KEY": "production-test-secret",
                "AUTH_USERNAME": "admin",
                "AUTH_PASSWORD_HASH": "test-hash",
                "RATELIMIT_STORAGE_URI": "redis://localhost:6379/0",
                "DATABASE": ":memory:",
                "AUTH_DISABLED": True,
            })
        self.assertTrue(app.config["SESSION_COOKIE_SECURE"])


if __name__ == "__main__":
    unittest.main()
