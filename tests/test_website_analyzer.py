import unittest
from unittest.mock import Mock, patch

import requests

from app.engines.website_analyzer import (
    MAX_RESPONSE_SIZE,
    analyze_website,
    get_public_ip_addresses,
)


class TestWebsiteAnalyzer(unittest.TestCase):

    def setUp(self):
        self.public_ip = ["93.184.216.34"]

    def make_response(
        self,
        content=b"<html><head><title>Example</title></head><body>Hello</body></html>",
        content_type="text/html",
        content_length="200",
    ):
        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {
            "Content-Type": content_type,
            "Content-Length": content_length,
        }
        response.iter_content.return_value = [content]
        return response

    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_private_hostname_is_blocked(self, mock_public):
        mock_public.return_value = None

        result = analyze_website("https://192.168.1.10")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["risk_score"], 20)
        self.assertTrue(any("blocked" in item.lower() for item in result["findings"]))

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_website_with_password_form(self, mock_public, mock_session):
        mock_public.return_value = self.public_ip
        response = self.make_response(
            b"""<html><head><title>Account Login</title></head><body>
            <form><input type="password"></form></body></html>"""
        )
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertEqual(result["forms_found"], 1)
        self.assertEqual(result["password_forms_found"], 1)
        self.assertEqual(result["external_links_found"], 0)
        self.assertEqual(result["risk_score"], 15)
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["title"], "Account Login")
        response.close.assert_called_once()
        session.close.assert_called_once()
        self.assertFalse(session.trust_env)

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_phishing_language_detection(self, mock_public, mock_session):
        mock_public.return_value = self.public_ip
        response = self.make_response(
            b"""<html><body>
            Verify your account immediately. Your account suspended.
            </body></html>"""
        )
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(
            any("phishing language" in item.lower() for item in result["findings"])
        )
        self.assertEqual(result["risk_score"], 15)
        session.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_redirect_detection_uses_score_based_risk_level(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        response = self.make_response()
        response.is_redirect = True
        response.headers = {"Location": "/next"}
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(any("redirect" in item.lower() for item in result["findings"]))
        self.assertEqual(result["risk_score"], 10)
        self.assertEqual(result["risk_level"], "Low")
        response.close.assert_called_once()
        session.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_redirect_preserves_medium_classification(self, mock_public, mock_session):
        mock_public.return_value = self.public_ip
        response = self.make_response()
        response.is_redirect = True
        session = mock_session.return_value
        session.get.return_value = response

        with patch(
            "app.engines.website_analyzer.analyze_url",
            return_value={
                "url": "https://example.com",
                "valid": True,
                "risk_score": 35,
                "risk_level": "Medium",
                "findings": ["Existing URL warning."],
            },
        ):
            result = analyze_website("https://example.com")

        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["risk_level"], "Medium")

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_non_html_preserves_high_risk_classification(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        response = self.make_response(content_type="application/pdf")
        session = mock_session.return_value
        session.get.return_value = response

        with patch(
            "app.engines.website_analyzer.analyze_url",
            return_value={
                "url": "https://example.com",
                "valid": True,
                "risk_score": 70,
                "risk_level": "High",
                "findings": ["Existing URL warning."],
            },
        ):
            result = analyze_website("https://example.com")

        self.assertEqual(result["risk_score"], 70)
        self.assertEqual(result["risk_level"], "High")
        response.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_declared_oversized_content_is_not_downloaded(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        response = self.make_response(content_length=str(MAX_RESPONSE_SIZE + 1))
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(any("exceeds" in item.lower() for item in result["findings"]))
        response.iter_content.assert_not_called()
        response.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_chunked_content_is_capped_and_marked_truncated(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        response = self.make_response(content_length=None)
        response.iter_content.return_value = [
            b"<html><body>",
            b"A" * MAX_RESPONSE_SIZE,
            b"extra bytes",
        ]
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertTrue(result["content_truncated"])
        self.assertTrue(
            any("inspection limit" in item.lower() for item in result["findings"])
        )
        response.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_more_than_twenty_external_links_are_flagged(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        links = "".join(
            f'<a href="https://external{i}.example/path">link</a>'
            for i in range(21)
        )
        response = self.make_response(f"<html><body>{links}</body></html>".encode())
        session = mock_session.return_value
        session.get.return_value = response

        result = analyze_website("https://example.com")

        self.assertEqual(result["external_links_found"], 21)
        self.assertTrue(
            any("external links" in item.lower() for item in result["findings"])
        )

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_tls_error_returns_database_compatible_risk_level(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        session = mock_session.return_value
        session.get.side_effect = requests.exceptions.SSLError("bad certificate")

        with patch(
            "app.engines.website_analyzer.analyze_url",
            return_value={
                "url": "https://example.com",
                "valid": True,
                "risk_score": 65,
                "risk_level": "High",
                "findings": ["Existing URL warning."],
            },
        ):
            result = analyze_website("https://example.com")

        self.assertEqual(result["risk_score"], 65)
        self.assertEqual(result["risk_level"], "High")
        session.close.assert_called_once()

    @patch("app.engines.website_analyzer.requests.Session")
    @patch("app.engines.website_analyzer.get_public_ip_addresses")
    def test_timeout_is_reported_and_session_is_closed(
        self, mock_public, mock_session
    ):
        mock_public.return_value = self.public_ip
        session = mock_session.return_value
        session.get.side_effect = requests.exceptions.Timeout()

        result = analyze_website("https://example.com")

        self.assertTrue(any("timed out" in item.lower() for item in result["findings"]))
        self.assertEqual(result["risk_level"], "Low")
        session.close.assert_called_once()

    def test_invalid_url(self):
        result = analyze_website("ftp://example.com")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["risk_score"], 0)

    def test_malformed_url_does_not_raise(self):
        result = analyze_website("https://[invalid")

        self.assertFalse(result["valid"])
        self.assertEqual(result["risk_level"], "Low")

    @patch("app.engines.website_analyzer.dns.resolver.Resolver")
    def test_dns_resolution_rejects_private_address(self, mock_resolver_class):
        resolver = mock_resolver_class.return_value
        public_answer = Mock()
        public_answer.rrset = [Mock(address="93.184.216.34")]
        private_answer = Mock()
        private_answer.rrset = [Mock(address="192.168.1.10")]
        resolver.resolve.side_effect = [public_answer, private_answer]

        self.assertIsNone(get_public_ip_addresses("mixed.example"))
        self.assertEqual(resolver.resolve.call_count, 2)

    @patch("app.engines.website_analyzer.dns.resolver.Resolver")
    def test_dns_resolution_returns_deduplicated_public_addresses(
        self, mock_resolver_class
    ):
        resolver = mock_resolver_class.return_value
        a_answer = Mock()
        a_answer.rrset = [
            Mock(address="93.184.216.34"),
            Mock(address="93.184.216.34"),
        ]
        aaaa_answer = Mock()
        aaaa_answer.rrset = [Mock(address="2606:4700:4700::1111")]
        resolver.resolve.side_effect = [a_answer, aaaa_answer]

        self.assertEqual(
            get_public_ip_addresses("public.example"),
            ["93.184.216.34", "2606:4700:4700::1111"],
        )
        self.assertEqual(resolver.timeout, 2.0)
        self.assertLessEqual(resolver.lifetime, 4.0)

    @patch("app.engines.website_analyzer.dns.resolver.Resolver")
    def test_dns_timeout_fails_closed(self, mock_resolver_class):
        import dns.exception

        resolver = mock_resolver_class.return_value
        resolver.resolve.side_effect = dns.exception.Timeout

        self.assertIsNone(get_public_ip_addresses("slow-dns.example"))
        self.assertEqual(resolver.resolve.call_count, 1)
        self.assertGreater(resolver.resolve.call_args.kwargs["lifetime"], 0)
        self.assertLessEqual(resolver.resolve.call_args.kwargs["lifetime"], 4.0)

    @patch("app.engines.website_analyzer.dns.resolver.Resolver")
    def test_dns_no_answer_for_ipv6_keeps_public_ipv4(self, mock_resolver_class):
        import dns.resolver

        resolver = mock_resolver_class.return_value
        a_answer = Mock()
        a_answer.rrset = [Mock(address="93.184.216.34")]
        no_aaaa = Mock()
        no_aaaa.rrset = None
        resolver.resolve.side_effect = [a_answer, no_aaaa]

        self.assertEqual(
            get_public_ip_addresses("ipv4-only.example"),
            ["93.184.216.34"],
        )


if __name__ == "__main__":
    unittest.main()
