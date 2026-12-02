import os
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app import create_app
from config import Config


class TestAuthentication(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "auth_test.db")
        self.config_patcher = patch.object(Config, "DATABASE", self.database_path)
        self.config_patcher.start()
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "phishguard-auth-test-secret",
            "AUTH_DISABLED": False,
            "AUTH_USERNAME": "admin",
            "AUTH_PASSWORD_HASH": generate_password_hash("Correct-Horse-42!"),
            "WTF_CSRF_ENABLED": False,
            "RATELIMIT_ENABLED": False,
        })
        self.client = self.app.test_client()

    def tearDown(self):
        self.config_patcher.stop()
        self.temp_dir.cleanup()

    def test_dashboard_redirects_to_login_when_unauthenticated(self):
        response = self.client.get("/", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_history_is_protected(self):
        response = self.client.get("/history", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_health_check_remains_public(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

    def test_valid_login_grants_access(self):
        response = self.client.post("/login", data={
            "username": "admin",
            "password": "Correct-Horse-42!",
        }, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")
        dashboard = self.client.get("/")
        self.assertEqual(dashboard.status_code, 200)

    def test_invalid_login_does_not_grant_access(self):
        response = self.client.post("/login", data={
            "username": "admin",
            "password": "incorrect",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"incorrect", response.data.lower())
        dashboard = self.client.get("/", follow_redirects=False)
        self.assertEqual(dashboard.status_code, 302)

    def test_logout_clears_authenticated_session(self):
        self.client.post("/login", data={
            "username": "admin",
            "password": "Correct-Horse-42!",
        })
        response = self.client.post("/logout", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])
        dashboard = self.client.get("/", follow_redirects=False)
        self.assertEqual(dashboard.status_code, 302)

    def test_login_rejects_external_redirect_target(self):
        response = self.client.post("/login", data={
            "username": "admin",
            "password": "Correct-Horse-42!",
            "next": "https://attacker.example/",
        }, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")


if __name__ == "__main__":
    unittest.main()
