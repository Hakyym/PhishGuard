import unittest
from unittest import result
from unittest.mock import patch

from app.engines.email_analyzer import analyze_email


class TestEmailAnalyzer(unittest.TestCase):

    def test_suspicious_email(self):
        result = analyze_email(
            "support@example.com",
            "Urgent: Verify Your Account",
            "Your account will be suspended. "
            "Provide your password immediately."
        )

        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["risk_level"], "Medium")

    def test_safe_email(self):
        result = analyze_email(
            "newsletter@example.com",
            "Monthly Newsletter",
            "Here are the latest company updates."
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")

    def test_reply_to_mismatch(self):
        result = analyze_email(
            "support@example.com",
            "Account Information",
            "Please review your account.",
            reply_to="attacker@malicious.example"
        )

        self.assertTrue(
            any("Reply-To" in finding for finding in result["findings"])
        )

    def test_credential_request(self):
        result = analyze_email(
            "admin@example.com",
            "Account Verification",
            "Please provide your password and OTP."
        )

        self.assertTrue(
            any("credential" in finding.lower()
                for finding in result["findings"])
        )

    def test_embedded_suspicious_url(self):
        result = analyze_email(
            "support@example.com",
            "Important Notice",
            "Visit http://192.168.1.10/login to verify your account."
        )

        self.assertEqual(len(result["embedded_urls"]), 1)

        self.assertEqual(
            result["embedded_urls"][0]["risk_level"],
            "Medium"
        )

    def test_risk_score_limit(self):
        result = analyze_email(
            "support@example.com",
            "Urgent account suspension",
            "Provide your password and bank details immediately. "
            "Your account will be suspended."
        )

        self.assertLessEqual(result["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()