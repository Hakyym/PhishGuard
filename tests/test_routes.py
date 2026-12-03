import os
import tempfile
import sqlite3
import unittest
from unittest.mock import patch

from app import create_app
from config import Config
from app.database import (
    get_recent_analyses,
    get_analysis_by_id,
    get_db_connection,
    search_analyses,
    save_analysis
)

class TestPhishGuardRoutes(unittest.TestCase):

    def setUp(self):

        # Create a temporary database for testing.
        self.temp_dir = tempfile.TemporaryDirectory()

        self.database_path = os.path.join(
            self.temp_dir.name,
            "test_phishguard.db"
        )

        # Configure Flask to use the temporary database.
        self.config_patcher = patch.object(
            Config,
            "DATABASE",
            self.database_path
        )

        self.config_patcher.start()

        # Create the Flask application.
        self.app = create_app({
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "phishguard-test-secret-key",
            "AUTH_DISABLED": True,
            "RATELIMIT_ENABLED": False
        })

        self.app.config["TESTING"] = True

        # Create the test client.
        self.client = self.app.test_client()

    def tearDown(self):

        self.config_patcher.stop()
        self.temp_dir.cleanup()

    def test_dashboard_route(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

    def test_health_route(self):

        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["application"], "PhishGuard")
        self.assertEqual(data["status"], "operational")

    def test_history_route(self):

        response = self.client.get("/history")

        self.assertEqual(response.status_code, 200)

    @patch("app.routes.analyze_url")
    def test_url_submission(self, mock_analyze_url):

        mock_analyze_url.return_value = {
            "valid": True,
            "hostname": "example.com",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": []
        }

        response = self.client.post(
            "/url-scanner",
            data={"url": "https://example.com"}
        )

        self.assertEqual(response.status_code, 200)

        mock_analyze_url.assert_called_once_with(
            "https://example.com"
        )

    @patch("app.routes.analyze_url")
    def test_url_analysis_is_saved_to_database(self, mock_analyze_url):

        mock_analyze_url.return_value = {
            "valid": True,
            "hostname": "example.com",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": []
        }

        self.client.post(
            "/url-scanner",
            data={"url": "https://example.com"}
        )

        with self.app.app_context():
            records = get_recent_analyses()

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["analysis_type"], "URL")
        self.assertEqual(records[0]["target"], "https://example.com")
        self.assertEqual(records[0]["risk_score"], 10)
        self.assertEqual(records[0]["risk_level"], "Low")
        self.assertEqual(records[0]["details"]["hostname"], "example.com")    
       
    @patch("app.routes.analyze_email")
    def test_email_analysis_is_saved_to_database(self, mock_analyze_email):

        mock_analyze_email.return_value = {
            "sender": "support@example.com",
            "sender_name": "Support",
            "reply_to": None,
            "subject": "Account update",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": [],
            "embedded_urls": []
        }

        self.client.post(
            "/email-analyzer",
            data={
                "sender": "support@example.com",
                "subject": "Account update",
                "body": "Your account information has been updated."
            }
        )

        with self.app.app_context():
            records = get_recent_analyses()

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["analysis_type"], "Email")
        self.assertEqual(records[0]["target"], "support@example.com")
        self.assertEqual(records[0]["risk_score"], 10)
        self.assertEqual(records[0]["risk_level"], "Low")
        self.assertEqual(records[0]["details"]["subject"], "Account update")
        self.assertNotIn("body", records[0]["details"])

    @patch("app.routes.analyze_website")
    def test_website_analysis_is_saved_to_database(self, mock_analyze_website):

        mock_analyze_website.return_value = {
            "hostname": "example.com",
            "title": "Example Domain",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": [],
            "forms_found": 2,
            "password_forms_found": 1,
            "external_links_found": 3
        }

        self.client.post(
            "/website-analyzer",
            data={"url": "https://example.com"}
        )

        with self.app.app_context():
            records = get_recent_analyses()

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["analysis_type"], "Website")
        self.assertEqual(records[0]["target"], "https://example.com")
        self.assertEqual(records[0]["risk_score"], 10)
        self.assertEqual(records[0]["risk_level"], "Low")
        self.assertEqual(records[0]["details"]["hostname"], "example.com")
        self.assertEqual(records[0]["details"]["title"], "Example Domain")
        self.assertEqual(records[0]["details"]["forms_found"], 2)
        self.assertEqual(records[0]["details"]["password_forms_found"], 1)
        self.assertEqual(records[0]["details"]["external_links_found"], 3)
   
    @patch("app.routes.analyze_website")
    def test_website_metrics_render_with_engine_field_names(self, mock_analyze_website):
        mock_analyze_website.return_value = {
            "url": "https://example.com",
            "hostname": "example.com",
            "title": "Example Domain",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": [],
            "forms_found": 2,
            "password_forms_found": 1,
            "external_links_found": 3
        }

        response = self.client.post(
            "/website-analyzer",
            data={"url": "https://example.com"}
        )

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("<strong>2</strong>", page)
        self.assertIn("<strong>1</strong>", page)
        self.assertIn("<strong>3</strong>", page)

    def test_history_filters_by_analysis_type(self):

        with self.app.app_context():

            save_analysis(
                analysis_type="URL",
                target="https://example.com",
                risk_score=10,
                risk_level="Low"
            )

            save_analysis(
                analysis_type="Email",
                target="support@example.com",
                risk_score=65,
                risk_level="High"
            )

            save_analysis(
                analysis_type="Website",
                target="https://testsite.com",
                risk_score=40,
                risk_level="Medium"
            )

        response = self.client.get("/history?type=Email")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        self.assertIn("support@example.com", page)
        self.assertNotIn("https://example.com", page)
        self.assertNotIn("https://testsite.com", page)

    def test_history_filters_by_risk_level(self):

        with self.app.app_context():

            save_analysis(
                analysis_type="URL",
                target="https://safe-example.com",
                risk_score=10,
                risk_level="Low"
            )

            save_analysis(
                analysis_type="Email",
                target="support@example.com",
                risk_score=65,
                risk_level="High"
            )

            save_analysis(
                analysis_type="Website",
                target="https://suspicious-site.com",
                risk_score=40,
                risk_level="Medium"
            )

        response = self.client.get("/history?risk=High")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        self.assertIn("support@example.com", page)
        self.assertNotIn("https://safe-example.com", page)
        self.assertNotIn("https://suspicious-site.com", page)
    
    def test_history_search_by_target(self):

        with self.app.app_context():

            save_analysis(
                analysis_type="URL",
                target="https://example.com",
                risk_score=10,
                risk_level="Low"
            )

            save_analysis(
                analysis_type="Email",
                target="support@example.com",
                risk_score=65,
                risk_level="High"
            )

        response = self.client.get("/history?search=support")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        self.assertIn("support@example.com", page)
        self.assertNotIn("https://example.com", page)
    
    def test_history_combined_filters(self):

        with self.app.app_context():

            save_analysis(
                analysis_type="URL",
                target="https://high-risk-url.com",
                risk_score=70,
                risk_level="High"
            )

            save_analysis(
                analysis_type="Email",
                target="fraud@example.com",
                risk_score=75,
                risk_level="High"
            )

            save_analysis(
                analysis_type="URL",
                target="https://safe-example.com",
                risk_score=10,
                risk_level="Low"
            )

        response = self.client.get("/history?type=URL&risk=High")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        self.assertIn("https://high-risk-url.com", page)
        self.assertNotIn("fraud@example.com", page)
        self.assertNotIn("https://safe-example.com", page)
    
    @patch("app.routes.analyze_email")
    def test_email_submission(self, mock_analyze_email):

        mock_analyze_email.return_value = {
            "sender": "support@example.com",
            "sender_name": "Support",
            "reply_to": None,
            "subject": "Account update",
            "risk_score": 10,
            "risk_level": "Low",
            "findings": [],
            "embedded_urls": []
        }

        response = self.client.post(
            "/email-analyzer",
            data={
                "sender": "support@example.com",
                "subject": "Account update",
                "body": "Your account information has been updated."
            }
        )

        self.assertEqual(response.status_code, 200)

        mock_analyze_email.assert_called_once()

    @patch("app.routes.analyze_website")
    def test_website_submission(self, mock_analyze_website):

        mock_analyze_website.return_value = {
            "hostname": "example.com",
            "title": "Example Domain",
            "risk_score": 0,
            "risk_level": "Low",
            "findings": [],
            "forms_found": 0,
            "password_forms_found": 0,
            "external_links_found": 0
        }

        response = self.client.post(
            "/website-analyzer",
            data={"url": "https://example.com"}
        )

        self.assertEqual(response.status_code, 200)

        mock_analyze_website.assert_called_once_with(
            "https://example.com"
        )

    def test_get_analysis_by_id(self):
        """Verify that an analysis can be retrieved using its ID."""

        with self.app.app_context():

            analysis_id = save_analysis(
                analysis_type="URL",
                target="https://example.com",
                risk_score=10,
                risk_level="Low",
                findings=["No major threats detected"],
                details={"hostname": "example.com"}
            )

            analysis = get_analysis_by_id(analysis_id)

            self.assertIsNotNone(analysis)
            self.assertEqual(analysis["id"], analysis_id)
            self.assertEqual(analysis["analysis_type"], "URL")
            self.assertEqual(analysis["target"], "https://example.com")
            self.assertEqual(analysis["risk_score"], 10)
            self.assertEqual(analysis["risk_level"], "Low")
            self.assertEqual(
                analysis["findings"],
                ["No major threats detected"]
            )
            self.assertEqual(
                analysis["details"]["hostname"],
                "example.com"
            )
    def test_get_nonexistent_analysis_by_id(self):
        """Verify that a nonexistent analysis ID returns None."""

        with self.app.app_context():

            analysis = get_analysis_by_id(999999)

            self.assertIsNone(analysis)
    
    def test_recent_analyses_respects_limit(self):
        """Verify that recent analysis retrieval respects its limit."""

        with self.app.app_context():

            save_analysis(
                "URL", "https://example1.com", 10, "Low"
            )

            save_analysis(
                "URL", "https://example2.com", 20, "Low"
            )

            save_analysis(
                "URL", "https://example3.com", 30, "Medium"
            )

            analyses = get_recent_analyses(limit=2)

            self.assertEqual(len(analyses), 2)
    
    def test_analysis_persists_after_reconnecting(self):
        """Verify that records remain available after reconnecting."""

        with self.app.app_context():

            analysis_id = save_analysis(
                analysis_type="URL",
                target="https://persistent-example.com",
                risk_score=15,
                risk_level="Low"
            )

            analysis = get_analysis_by_id(analysis_id)

            self.assertIsNotNone(analysis)
            self.assertEqual(
                analysis["target"],
                "https://persistent-example.com"
            )

    def test_malformed_json_is_handled_safely(self):
        """Verify that malformed JSON does not crash database retrieval."""

        with self.app.app_context():

            analysis_id = save_analysis(
                analysis_type="URL",
                target="https://example.com",
                risk_score=20,
                risk_level="Low"
            )

            connection = get_db_connection()

            try:
                connection.execute("""
                    UPDATE analyses
                    SET findings = ?, details = ?
                    WHERE id = ?
                """, (
                    "{invalid json",
                    "{broken json",
                    analysis_id
                ))

                connection.commit()

            finally:
                connection.close()

            # Test retrieval by ID.
            analysis = get_analysis_by_id(analysis_id)

            self.assertEqual(analysis["findings"], [])
            self.assertEqual(analysis["details"], {})

            # Test recent analysis retrieval.
            recent = get_recent_analyses(limit=10)

            self.assertEqual(recent[0]["findings"], [])
            self.assertEqual(recent[0]["details"], {})

            # Test search retrieval.
            searched = search_analyses(
                search_term="example.com"
            )

            self.assertEqual(searched[0]["findings"], [])
            self.assertEqual(searched[0]["details"], {})

    def test_database_handles_missing_analysis_data(self):
        """Verify default values for missing findings and details."""

        with self.app.app_context():

            analysis_id = save_analysis(
                analysis_type="URL",
                target="https://example.com",
                risk_score=10,
                risk_level="Low"
            )

            analysis = get_analysis_by_id(analysis_id)

            self.assertEqual(analysis["findings"], [])
            self.assertEqual(analysis["details"], {})
    
    def test_invalid_risk_scores_are_rejected(self):
        """Verify that invalid risk scores cannot be saved."""

        invalid_scores = [-1, 101, 10.5, "50", True, False]

        with self.app.app_context():

            for score in invalid_scores:

                with self.subTest(score=score):

                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type="URL",
                            target="https://example.com",
                            risk_score=score,
                            risk_level="Low"
                        )
    
    def test_valid_boundary_risk_scores_are_accepted(self):
        """Verify that risk scores of 0 and 100 are accepted."""

        with self.app.app_context():

            for score in [0, 100]:

                with self.subTest(score=score):

                    analysis_id = save_analysis(
                        analysis_type="URL",
                        target="https://example.com",
                        risk_score=score,
                        risk_level="Low" if score == 0 else "High"
                    )

                    analysis = get_analysis_by_id(analysis_id)

                    self.assertEqual(analysis["risk_score"], score)                    

    def test_inconsistent_risk_levels_are_rejected(self):
        """Verify that risk levels must match their risk scores."""

        invalid_cases = [
            (15, "Medium"),
            (15, "High"),
            (45, "Low"),
            (45, "High"),
            (85, "Low"),
            (85, "Medium")
        ]

        with self.app.app_context():

            for score, level in invalid_cases:

                with self.subTest(score=score, level=level):

                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type="URL",
                            target="https://example.com",
                            risk_score=score,
                            risk_level=level
                        )

    def test_valid_risk_levels_are_accepted(self):
        """Verify that valid risk scores match their classifications."""

        valid_cases = [
            (0, "Low"),
            (29, "Low"),
            (30, "Medium"),
            (59, "Medium"),
            (60, "High"),
            (100, "High")
        ]

        with self.app.app_context():

            for score, level in valid_cases:

                with self.subTest(score=score, level=level):

                    analysis_id = save_analysis(
                        analysis_type="URL",
                        target="https://example.com",
                        risk_score=score,
                        risk_level=level
                    )

                    analysis = get_analysis_by_id(analysis_id)

                    self.assertEqual(analysis["risk_score"], score)
                    self.assertEqual(analysis["risk_level"], level)

    def test_invalid_analysis_types_are_rejected(self):
        """Verify that unsupported analysis types cannot be saved."""

        invalid_types = [
            "",
            "Unknown",
            "URLS",
            "url",
            "EMAIL",
            None,
            123
        ]

        with self.app.app_context():

            for analysis_type in invalid_types:

                with self.subTest(analysis_type=analysis_type):

                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type=analysis_type,
                            target="https://example.com",
                            risk_score=10,
                            risk_level="Low"
                        )

    def test_valid_analysis_types_are_accepted(self):
        """Verify that all supported analysis types can be saved."""

        valid_types = ["URL", "Email", "Website"]

        with self.app.app_context():

            for analysis_type in valid_types:

                with self.subTest(analysis_type=analysis_type):

                    analysis_id = save_analysis(
                        analysis_type=analysis_type,
                        target="https://example.com",
                        risk_score=10,
                        risk_level="Low"
                    )

                    analysis = get_analysis_by_id(analysis_id)

                    self.assertEqual(
                        analysis["analysis_type"],
                        analysis_type
                    )

    def test_invalid_analysis_targets_are_rejected(self):
        """Verify that empty or invalid analysis targets are rejected."""

        invalid_targets = [
            "",
            "   ",
            "\t",
            None,
            12345,
            False
        ]

        with self.app.app_context():

            for target in invalid_targets:

                with self.subTest(target=target):

                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type="URL",
                            target=target,
                            risk_score=10,
                            risk_level="Low"
                        )

    def test_valid_analysis_targets_are_accepted(self):
        """Verify valid targets are saved correctly."""

        valid_targets = [
            "https://example.com",
            "user@example.com",
            "  https://example.com  "
        ]

        with self.app.app_context():

            for target in valid_targets:

                with self.subTest(target=target):

                    analysis_id = save_analysis(
                        analysis_type="URL",
                        target=target,
                        risk_score=10,
                        risk_level="Low"
                    )

                    analysis = get_analysis_by_id(analysis_id)

                    self.assertEqual(
                        analysis["target"],
                        target.strip()
                    )   

    def test_invalid_findings_data_is_rejected(self):
        invalid_values = [
            "suspicious activity",
            {"finding": "Invalid structure"},
            123,
            True
        ]

        with self.app.app_context():
            for findings in invalid_values:
                with self.subTest(findings=findings):
                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type="URL",
                            target="https://example.com",
                            risk_score=10,
                            risk_level="Low",
                            findings=findings,
                            details={}
                        )

    def test_invalid_details_data_is_rejected(self):
        invalid_values = [
            "website metadata",
            ["title", "Example"],
            123,
            True
        ]

        with self.app.app_context():
            for details in invalid_values:
                with self.subTest(details=details):
                    with self.assertRaises(ValueError):
                        save_analysis(
                            analysis_type="URL",
                            target="https://example.com",
                            risk_score=10,
                            risk_level="Low",
                            findings=[],
                            details=details
                        )

    def test_database_constraints_reject_invalid_records(self):
        invalid_records = [
            ("Unknown", "example.com", 10, "Low"),
            ("URL", "example.com", -1, "Low"),
            ("URL", "example.com", 101, "High"),
            ("URL", "example.com", 10, "High"),
            ("URL", "   ", 10, "Low"),
            ("URL", "example.com", 10.5, "Low"),
        ]

        with self.app.app_context():
            connection = get_db_connection()

        try:
                for record in invalid_records:
                    with self.subTest(record=record):
                        with self.assertRaises(sqlite3.IntegrityError):
                            connection.execute("""
                                INSERT INTO analyses (
                                    analysis_type,
                                    target,
                                    risk_score,
                                    risk_level
                            )
                            VALUES (?, ?, ?, ?)
                        """, record)

        finally:
            connection.close()

if __name__ == "__main__":
    unittest.main()