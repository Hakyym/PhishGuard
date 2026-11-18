import unittest
from unittest.mock import patch, Mock

from app.engines.website_analyzer import analyze_website


class TestWebsiteAnalyzer(unittest.TestCase):

    @patch("app.engines.website_analyzer.is_public_hostname")
    def test_private_hostname_is_blocked(self, mock_public):
        mock_public.return_value = False

        result = analyze_website("https://192.168.1.10")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Blocked")

    @patch("app.engines.website_analyzer.is_public_hostname")
    def test_website_with_password_form(self, mock_public):
        mock_public.return_value = True

        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {
            "Content-Type": "text/html",
            "Content-Length": "200"
        }
        response.iter_content.return_value = [
            b"""
            <html>
                <head><title>Account Login</title></head>
                <body>
                    <form>
                        <input type="password">
                    </form>
                </body>
            </html>
            """
        ]

        with patch(
            "app.engines.website_analyzer.requests.get",
            return_value=response
        ):
            result = analyze_website("https://example.com")

        self.assertEqual(result["password_forms_found"], 1)
        self.assertGreaterEqual(result["risk_score"], 15)

    @patch("app.engines.website_analyzer.is_public_hostname")
    def test_phishing_language_detection(self, mock_public):
        mock_public.return_value = True

        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {
            "Content-Type": "text/html",
            "Content-Length": "200"
        }
        response.iter_content.return_value = [
            b"""
            <html>
                <head><title>Security Alert</title></head>
                <body>
                    Verify your account immediately.
                    Your account suspended.
                </body>
            </html>
            """
        ]

        with patch(
            "app.engines.website_analyzer.requests.get",
            return_value=response
        ):
            result = analyze_website("https://example.com")

        self.assertTrue(
            any(
                "phishing language" in finding.lower()
                for finding in result["findings"]
            )
        )

    @patch("app.engines.website_analyzer.is_public_hostname")
    def test_redirect_detection(self, mock_public):
        mock_public.return_value = True

        response = Mock()
        response.is_redirect = True
        response.is_permanent_redirect = False

        with patch(
            "app.engines.website_analyzer.requests.get",
            return_value=response
        ):
            result = analyze_website("https://example.com")

        self.assertTrue(
            any("redirect" in finding.lower()
                for finding in result["findings"])
        )

    def test_invalid_url(self):
        result = analyze_website("ftp://example.com")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Invalid")


if __name__ == "__main__":
    unittest.main()