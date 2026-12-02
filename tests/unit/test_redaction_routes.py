"""Integration tests for PDF redaction endpoints."""

from securewaste.core.upload import Limits, validate_upload
from securewaste.core.extraction import PageText
from securewaste.services.detect_service import detect_pages
from securewaste.services.scan_persistence import (
    persist_completed_scan,
    utc_now,
)
from securewaste.core.detection.catalogue import RULESET_VERSION

import pymupdf


def seed_document(db, file_type="pdf"):
    raw = "alice@example.com"

    if file_type == "pdf":
        with pymupdf.open() as pdf:
            page = pdf.new_page()
            page.insert_text((72, 72), raw)
            data = pdf.tobytes()
    else:
        data = raw.encode("utf-8")

    upload = validate_upload(
        f"synthetic.{file_type}",
        data,
        Limits(10485760, 100, 1000000),
    )

    findings = detect_pages(
        [PageText(1, raw)],
        [],
        0.0,
        b"synthetic-test-key",
    )

    document_id, scan_id = persist_completed_scan(
        db,
        upload,
        findings,
        utc_now(),
        RULESET_VERSION,
    )

    return document_id, findings


def test_redaction_selection_page(client, db):
    document_id, findings = seed_document(db)

    response = client.get(
        f"/documents/{document_id}/redact"
    )

    assert response.status_code == 200

    html = response.get_data(as_text=True)

    assert "PDF Redaction" in html
    assert "finding_ids" in html
    assert findings[0].id in html
    assert "alice@example.com" not in html
    assert "csrf_token" in html


def test_unknown_document_returns_404(client):
    response = client.get(
        "/documents/nonexistent/redact"
    )

    assert response.status_code == 404


def test_txt_redaction_returns_409(client, db):
    document_id, _ = seed_document(db, "txt")

    response = client.get(
        f"/documents/{document_id}/redact"
    )

    assert response.status_code == 409
