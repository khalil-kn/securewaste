"""Integration tests for local scan persistence."""

import sqlite3
from pathlib import Path

from securewaste.core.upload import Limits, validate_upload
from securewaste.core.extraction import PageText
from securewaste.services.detect_service import detect_pages
from securewaste.services.scan_persistence import (
    persist_completed_scan,
    utc_now,
)
from securewaste.db.repositories import (
    get_document,
    get_latest_completed_scan,
    list_findings,
)


def test_persist_completed_scan():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    try:
        schema = Path("securewaste/db/schema.sql")
        conn.executescript(schema.read_text(encoding="utf-8"))

        raw = "alice@example.com"

        upload = validate_upload(
            "synthetic.txt",
            raw.encode("utf-8"),
            Limits(
                max_bytes=10485760,
                max_pdf_pages=100,
                max_extracted_chars=1000000,
            ),
        )

        findings = detect_pages(
            [PageText(1, raw)],
            [],
            0.0,
            b"synthetic-persistence-test-key",
        )

        assert len(findings) == 1

        document_id, scan_id = persist_completed_scan(
            conn,
            upload,
            findings,
            utc_now(),
            "test-v1",
        )

        document = get_document(conn, document_id)
        scan = get_latest_completed_scan(conn, document_id)
        stored = list_findings(conn, scan_id)

        assert document["sha256"] == upload.sha256
        assert document["stored_name"] == upload.stored_name
        assert scan["id"] == scan_id
        assert scan["status"] == "completed"
        assert len(stored) == 1
        assert stored[0]["id"] == findings[0].id
        assert stored[0]["value_hmac"] == findings[0].value_hmac
        assert raw not in stored[0]["masked_value"]
        assert raw not in stored[0]["context_masked"]

        database_dump = "\n".join(conn.iterdump())
        assert raw not in database_dump

    finally:
        conn.close()
