import unittest

from app.engines.url_detector import analyze_url


class TestURLDetector(unittest.TestCase):

    def test_safe_https_url(self):
        result = analyze_url("https://www.google.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")

    def test_ip_address_detection(self):
        result = analyze_url("http://192.168.1.10/login")

        self.assertIn(
            "The URL uses an IP address instead of a domain name.",
            result["findings"]
        )

    def test_http_detection(self):
        result = analyze_url("http://example.com")

        self.assertIn(
            "The URL uses HTTP instead of encrypted HTTPS.",
            result["findings"]
        )

    def test_url_shortener_detection(self):
        result = analyze_url("https://bit.ly/example")

        self.assertIn(
            "The URL uses a known URL shortening service.",
            result["findings"]
        )

    def test_punycode_detection(self):
        result = analyze_url("https://xn--example-ova.com")

        self.assertTrue(
            any("punycode" in finding.lower()
                for finding in result["findings"])
        )

    def test_empty_url(self):
        result = analyze_url("")

        self.assertFalse(result["valid"])

    def test_invalid_scheme(self):
        result = analyze_url("ftp://example.com")

        self.assertFalse(result["valid"])

    def test_risk_score_limit(self):
        result = analyze_url(
            "http://192.168.1.10/login/verify/account/password"
        )

        self.assertLessEqual(result["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()