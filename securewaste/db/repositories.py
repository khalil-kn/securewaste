"""Repositories: the only place that writes SQL (ADR-0003).

Rules for everyone adding functions here:
  * parameterised queries only — conn.execute("... WHERE id = ?", (doc_id,)), never f-strings (T-05);
  * one small function per query (insert_document, get_document, list_findings, ...);
  * never accept or return raw sensitive values — findings carry masked_value and value_hmac only.

Filled in Milestone 3 (persistence). Example of the expected style:

    def get_document(conn, document_id: str) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM documents WHERE id = ?", (document_id,)).fetchone()
"""


def get_document(conn, document_id: str):
    """Retrieve document metadata by ID."""
    return conn.execute(
        "SELECT * FROM documents WHERE id = ?",
        (document_id,),
    ).fetchone()


def get_latest_completed_scan(conn, document_id: str):
    """Retrieve the latest completed scan for a document."""
    return conn.execute(
        """
        SELECT * FROM scans
        WHERE document_id = ? AND status = 'completed'
        ORDER BY finished_at DESC, id DESC
        LIMIT 1
        """,
        (document_id,),
    ).fetchone()


def list_findings(conn, scan_id: str):
    """Retrieve masked findings belonging to a scan."""
    return conn.execute(
        """
        SELECT * FROM findings
        WHERE scan_id = ?
        ORDER BY page_number, char_start, id
        """,
        (scan_id,),
    ).fetchall()


def insert_redaction(
    conn,
    redaction_id: str,
    document_id: str,
    scan_id: str,
    output_name: str,
    status: str,
    redacted_count: int,
    unmappable_count: int,
    created_at: str,
):
    """Record a redaction result without raw sensitive values."""
    conn.execute(
        """
        INSERT INTO redactions (
            id, document_id, scan_id, output_name,
            status, redacted_count, unmappable_count,
            created_at
        )
        SELECT ?, ?, id, ?, ?, ?, ?, ?
        FROM scans
        WHERE id = ? AND document_id = ?
        """,
        (
            redaction_id,
            document_id,
            output_name,
            status,
            redacted_count,
            unmappable_count,
            created_at,
            scan_id,
            document_id,
        ),
    )

    if conn.execute("SELECT changes()").fetchone()[0] != 1:
        raise ValueError("Invalid document and scan association")


def insert_redaction_item(
    conn,
    redaction_id: str,
    finding_id: str,
    outcome: str,
):
    """Record an outcome only for a finding from the same scan."""
    cursor = conn.execute(
        """
        INSERT INTO redaction_items (
            redaction_id, finding_id, outcome
        )
        SELECT r.id, f.id, ?
        FROM redactions AS r
        JOIN findings AS f ON f.scan_id = r.scan_id
        WHERE r.id = ? AND f.id = ?
        """,
        (outcome, redaction_id, finding_id),
    )

    if cursor.rowcount != 1:
        raise ValueError("Invalid redaction and finding association")


def get_redaction(conn, redaction_id: str):
    """Retrieve a recorded redaction result."""
    return conn.execute(
        "SELECT * FROM redactions WHERE id = ?",
        (redaction_id,),
    ).fetchone()


def list_redaction_items(conn, redaction_id: str):
    """Retrieve redaction outcomes with masked finding information."""
    return conn.execute(
        """
        SELECT
            ri.finding_id,
            ri.outcome,
            f.masked_value,
            f.page_number,
            f.category
        FROM redaction_items AS ri
        JOIN findings AS f ON f.id = ri.finding_id
        WHERE ri.redaction_id = ?
        ORDER BY f.page_number, f.id
        """,
        (redaction_id,),
    ).fetchall()


def insert_document(conn, document_id, upload, uploaded_at):
    """Persist validated document metadata."""
    conn.execute(
        """
        INSERT INTO documents (
            id, display_name, stored_name, file_type,
            size_bytes, sha256, page_count, uploaded_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            document_id,
            upload.display_name,
            upload.stored_name,
            upload.file_type,
            upload.size_bytes,
            upload.sha256,
            upload.page_count,
            uploaded_at,
        ),
    )


def insert_completed_scan(
    conn,
    scan_id,
    document_id,
    ruleset_version,
    started_at,
    finished_at,
):
    """Persist a successfully completed scan."""
    conn.execute(
        """
        INSERT INTO scans (
            id, document_id, status,
            ruleset_version, started_at, finished_at
        )
        VALUES (?, ?, 'completed', ?, ?, ?)
        """,
        (
            scan_id,
            document_id,
            ruleset_version,
            started_at,
            finished_at,
        ),
    )


def insert_finding(conn, finding_id, scan_id, finding, updated_at):
    """Persist masked finding data and its keyed fingerprint."""
    conn.execute(
        """
        INSERT INTO findings (
            id, scan_id, rule_id, category,
            severity, confidence, page_number,
            char_start, char_end, occurrences,
            masked_value, value_hmac, context_masked,
            explanation, recommendation,
            review_status, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            finding_id,
            scan_id,
            finding.rule_id,
            finding.category.value,
            finding.severity.value,
            finding.confidence,
            finding.page_number,
            finding.char_start,
            finding.char_end,
            finding.occurrences,
            finding.masked_value,
            finding.value_hmac,
            finding.context,
            finding.explanation,
            finding.recommendation,
            finding.review_status.value,
            updated_at,
        ),
    )


def list_document_redactions(conn, document_id):
    return conn.execute(
        "SELECT * FROM redactions WHERE document_id = ?",
        (document_id,),
    ).fetchall()


def delete_document(conn, document_id):
    cursor = conn.execute(
        "DELETE FROM documents WHERE id = ?",
        (document_id,),
    )
    return cursor.rowcount == 1


def list_documents(conn):
    return conn.execute(
        """
        SELECT d.*,
            (
                SELECT COUNT(*)
                FROM redactions r
                WHERE r.document_id = d.id
            ) AS redaction_count
        FROM documents d
        ORDER BY d.uploaded_at DESC, d.id DESC
        """
    ).fetchall()
