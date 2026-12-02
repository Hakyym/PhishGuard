import os
import sqlite3
import tempfile
import unittest

from unittest.mock import patch

from config import Config
from app import create_app


class TestDatabaseMigrations(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.database_path = os.path.join(
            self.temp_dir.name,
            "migration_test.db"
        )

        self.config_patcher = patch.object(
            Config,
            "DATABASE",
            self.database_path
        )

        self.config_patcher.start()

    def tearDown(self):
        self.config_patcher.stop()
        self.temp_dir.cleanup()

    def test_migration_preserves_existing_records(self):
        # Create a database using the original schema.
        connection = sqlite3.connect(self.database_path)

        connection.execute("""
            CREATE TABLE analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                findings TEXT,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Insert a record into the old database.
        connection.execute("""
            INSERT INTO analyses (
                id,
                analysis_type,
                target,
                risk_score,
                risk_level,
                findings,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            25,
            "Website",
            "https://example.com",
            10,
            "Low",
            '["No major threats detected"]',
            '{"hostname": "example.com"}',
            "2026-01-15 10:30:00"
        ))

        connection.commit()
        connection.close()

        # Initialize Flask and trigger the migration.
        app = create_app({
            "TESTING": True,
            "SECRET_KEY": "phishguard-migration-test-secret",
            "AUTH_DISABLED": True,
            "RATELIMIT_ENABLED": False,
        })

        # Verify the migrated database.
        connection = sqlite3.connect(self.database_path)

        try:
            record = connection.execute("""
                SELECT *
                FROM analyses
                WHERE id = 25
            """).fetchone()

            self.assertIsNotNone(record)
            self.assertEqual(record[0], 25)
            self.assertEqual(record[1], "Website")
            self.assertEqual(record[2], "https://example.com")
            self.assertEqual(record[3], 10)
            self.assertEqual(record[4], "Low")
            self.assertEqual(
                record[5],
                '["No major threats detected"]'
            )
            self.assertEqual(
                record[6],
                '{"hostname": "example.com"}'
            )
            self.assertEqual(
                record[7],
                "2026-01-15 10:30:00"
            )

            schema_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]

            self.assertEqual(schema_version, 1)

        finally:
            connection.close()


    def test_newer_schema_version_is_rejected_without_modification(self):
        connection = sqlite3.connect(self.database_path)
        connection.execute("CREATE TABLE future_table (value TEXT)")
        connection.execute("PRAGMA user_version = 99")
        connection.commit()
        connection.close()

        with self.assertRaisesRegex(RuntimeError, "newer than this PhishGuard"):
            create_app({
                "TESTING": True,
                "SECRET_KEY": "phishguard-migration-test-secret",
                "AUTH_DISABLED": True,
                "RATELIMIT_ENABLED": False,
            })

        connection = sqlite3.connect(self.database_path)
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            table = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='future_table'"
            ).fetchone()
            self.assertEqual(version, 99)
            self.assertIsNotNone(table)
        finally:
            connection.close()

    def test_incomplete_legacy_schema_fails_without_replacing_table(self):
        connection = sqlite3.connect(self.database_path)
        connection.execute("CREATE TABLE analyses (id INTEGER PRIMARY KEY, target TEXT)")
        connection.commit()
        connection.close()

        with self.assertRaisesRegex(RuntimeError, "missing columns"):
            create_app({
                "TESTING": True,
                "SECRET_KEY": "phishguard-migration-test-secret",
                "AUTH_DISABLED": True,
                "RATELIMIT_ENABLED": False,
            })

        connection = sqlite3.connect(self.database_path)
        try:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(analyses)")
            }
            self.assertEqual(columns, {"id", "target"})
            self.assertEqual(
                connection.execute("PRAGMA user_version").fetchone()[0], 0
            )
        finally:
            connection.close()



if __name__ == "__main__":
    unittest.main()