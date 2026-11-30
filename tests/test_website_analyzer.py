import unittest
from unittest.mock import patch, Mock

from app.engines.website_analyzer import analyze_website


class TestWebsiteAnalyzer(unittest.TestCase):

    def setUp(self):
        self.public_ip = ["93.184.216.34"]

    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_private_hostname_is_blocked(self, mock_public):
        mock_public.return_value = None

        result = analyze_website("https://192.168.1.10")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Blocked")

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_website_with_password_form(
        self,
        mock_public,
        mock_session
    ):
        mock_public.return_value = self.public_ip

        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {
            "Content-Type": "text/html",
            "Content-Length": "200"
        }

        response.iter_content.return_value = [
            b"""<html>
            <head><title>Account Login</title></head>
            <body>
                <form>
                    <input type="password">
                </form>
            </body>
            </html>"""
        ]

        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertEqual(result["password_forms_found"], 1)
        self.assertGreaterEqual(result["risk_score"], 15)
        session.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_phishing_language_detection(
        self,
        mock_public,
        mock_session
    ):
        mock_public.return_value = self.public_ip

        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {
            "Content-Type": "text/html",
            "Content-Length": "200"
        }

        response.iter_content.return_value = [
            b"""<html>
            <head><title>Security Alert</title></head>
            <body>
                Verify your account immediately.
                Your account suspended.
            </body>
            </html>"""
        ]

        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(
            any(
                "phishing language" in finding.lower()
                for finding in result["findings"]
            )
        )

        session.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_redirect_detection(
        self,
        mock_public,
        mock_session
    ):
        mock_public.return_value = self.public_ip

        response = Mock()
        response.is_redirect = True
        response.is_permanent_redirect = False

        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(
            any(
                "redirect" in finding.lower()
                for finding in result["findings"]
            )
        )

        session.close.assert_called_once()

    def test_invalid_url(self):
        result = analyze_website("ftp://example.com")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Invalid")


if __name__ == "__main__":
    unittest.main()