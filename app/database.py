import json
import sqlite3

from flask import current_app


def safe_json_loads(value, fallback):
    """Safely decode JSON data, returning a fallback if decoding fails."""

    try:
        return json.loads(value) if value else fallback

    except (json.JSONDecodeError, TypeError):
        return fallback


def get_db_connection():
    """Create a connection to the PhishGuard database."""

    connection = sqlite3.connect(
        current_app.config["DATABASE"],
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


def init_db(app):
    """Create the database and migrate its schema safely."""

    with app.app_context():

        connection = get_db_connection()

        try:
            # Begin an explicit transaction.
            connection.execute("BEGIN IMMEDIATE")

            # Check whether the analyses table already exists.
            table_exists = connection.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name = 'analyses'
            """).fetchone()

            if not table_exists:

                # Create a new table with database-level constraints.
                connection.execute("""
                    CREATE TABLE analyses (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,

                        analysis_type TEXT NOT NULL
                            CHECK (
                                analysis_type IN ('URL', 'Email', 'Website')
                            ),

                        target TEXT NOT NULL
                            CHECK (LENGTH(TRIM(target)) > 0),

                        risk_score INTEGER NOT NULL
                            CHECK (
                                typeof(risk_score) = 'integer'
                                AND risk_score BETWEEN 0 AND 100
                            ),

                        risk_level TEXT NOT NULL
                            CHECK (
                                risk_level = CASE
                                    WHEN risk_score < 30 THEN 'Low'
                                    WHEN risk_score < 60 THEN 'Medium'
                                    ELSE 'High'
                                END
                            ),

                        findings TEXT,
                        details TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)

            else:

                # Check the current database schema version.
                schema_version = connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]

                if schema_version < 1:

                    # Create a replacement table.
                    connection.execute("""
                        CREATE TABLE analyses_new (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,

                            analysis_type TEXT NOT NULL
                                CHECK (
                                    analysis_type IN (
                                        'URL', 'Email', 'Website'
                                    )
                                ),

                            target TEXT NOT NULL
                                CHECK (LENGTH(TRIM(target)) > 0),

                            risk_score INTEGER NOT NULL
                                CHECK (
                                    typeof(risk_score) = 'integer'
                                    AND risk_score BETWEEN 0 AND 100
                                ),

                            risk_level TEXT NOT NULL
                                CHECK (
                                    risk_level = CASE
                                        WHEN risk_score < 30 THEN 'Low'
                                        WHEN risk_score < 60 THEN 'Medium'
                                        ELSE 'High'
                                    END
                                ),

                            findings TEXT,
                            details TEXT,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    """)

                    # Copy all existing records.
                    connection.execute("""
                        INSERT INTO analyses_new (
                            id,
                            analysis_type,
                            target,
                            risk_score,
                            risk_level,
                            findings,
                            details,
                            created_at
                        )
                        SELECT
                            id,
                            analysis_type,
                            target,
                            risk_score,
                            risk_level,
                            findings,
                            details,
                            created_at
                        FROM analyses
                    """)

                    # Replace the old table.
                    connection.execute("DROP TABLE analyses")

                    connection.execute("""
                        ALTER TABLE analyses_new
                        RENAME TO analyses
                    """)

            # Record the current schema version.
            connection.execute("PRAGMA user_version = 1")

            # Recreate the existing index.
            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_analyses_created_at
                ON analyses(created_at)
            """)

            # Commit the migration.
            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

def save_analysis(
    analysis_type,
    target,
    risk_score,
    risk_level,
    findings=None,
    details=None
):
    """Save an analysis result to the database."""

    # Validate risk score.
    if (
        isinstance(risk_score, bool)
        or not isinstance(risk_score, int)
        or not 0 <= risk_score <= 100
    ):
        raise ValueError(
            "Risk score must be an integer between 0 and 100."
        )

    # Validate risk level against risk score.
    expected_risk_level = (
        "Low" if risk_score < 30
        else "Medium" if risk_score < 60
        else "High"
    )

    if risk_level != expected_risk_level:
        raise ValueError(
            f"Risk level must be '{expected_risk_level}' "
            f"for a risk score of {risk_score}."
        )
    
    # Validate analysis target.
    if not isinstance(target, str) or not target.strip():
        raise ValueError(
            "Analysis target must be a non-empty string."
        )

    target = target.strip()

    # Validate findings.
    if findings is not None and not isinstance(findings, list):
        raise ValueError("Findings must be a list.")

    # Validate details.
    if details is not None and not isinstance(details, dict):
        raise ValueError("Details must be a dictionary.")

    # Validate analysis type.
    allowed_analysis_types = {"URL", "Email", "Website"}

    if (
        not isinstance(analysis_type, str)
        or analysis_type not in allowed_analysis_types
    ):
        raise ValueError(
            "Analysis type must be URL, Email, or Website."
        )

    # Save validated analysis.
    connection = get_db_connection()

    try:
        cursor = connection.execute("""
            INSERT INTO analyses (
                analysis_type,
                target,
                risk_score,
                risk_level,
                findings,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            analysis_type,
            target,
            risk_score,
            risk_level,
            json.dumps(findings or []),
            json.dumps(details or {})
        ))

        connection.commit()

        return cursor.lastrowid

    finally:
        connection.close()


def get_recent_analyses(limit=20):
    """Retrieve the most recent analysis records."""

    limit = max(1, min(int(limit), 1000))

    connection = get_db_connection()

    try:
        records = connection.execute("""
            SELECT *
            FROM analyses
            ORDER BY created_at DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    finally:
        connection.close()

    results = []

    for record in records:

        item = dict(record)

        item["findings"] = safe_json_loads(
            item["findings"],
            []
        )

        item["details"] = safe_json_loads(
            item["details"],
            {}
        )

        results.append(item)

    return results


def get_analysis_by_id(analysis_id):
    """Retrieve an individual analysis record."""

    connection = get_db_connection()

    try:
        record = connection.execute("""
            SELECT *
            FROM analyses
            WHERE id = ?
        """, (analysis_id,)).fetchone()

    finally:
        connection.close()

    if record is None:
        return None

    result = dict(record)

    result["findings"] = safe_json_loads(
        result["findings"],
        []
    )

    result["details"] = safe_json_loads(
        result["details"],
        {}
    )

    return result


def search_analyses(
    search_term="",
    analysis_type="",
    risk_level="",
    limit=100
):
    """Search and filter analysis records."""

    limit = max(1, min(int(limit), 1000))

    connection = get_db_connection()

    try:
        query = """
            SELECT *
            FROM analyses
            WHERE 1=1
        """

        parameters = []

        if search_term:
            query += " AND target LIKE ?"
            parameters.append(f"%{search_term.strip()}%")

        if analysis_type:
            query += " AND analysis_type = ?"
            parameters.append(analysis_type)

        if risk_level:
            query += " AND risk_level = ?"
            parameters.append(risk_level)

        query += """
            ORDER BY created_at DESC, id DESC
            LIMIT ?
        """

        parameters.append(limit)

        records = connection.execute(
            query,
            parameters
        ).fetchall()

    finally:
        connection.close()

    results = []

    for record in records:

        item = dict(record)

        item["findings"] = safe_json_loads(
            item["findings"],
            []
        )

        item["details"] = safe_json_loads(
            item["details"],
            {}
        )

        results.append(item)

    return results