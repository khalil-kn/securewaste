"""End-to-end tests for selective PDF redaction."""

from pathlib import Path

import pymupdf
import pytest

from securewaste.core.security_policy import policy_ruleset_version
from securewaste.core.upload import Limits, validate_upload
from securewaste.db.connection import get_db
from securewaste.db.repositories import get_redaction
from securewaste.services.detect_service import scan_file
from securewaste.services.policy_sync import refresh_policy
from securewaste.services.redaction_retention import (
    retain_pdf_for_redaction,
)
from securewaste.services.scan_persistence import utc_now


@pytest.fixture
def retained_document(app_factory, tmp_path):

    app = app_factory(WTF_CSRF_ENABLED=False)
    source = tmp_path / "invoice.pdf"

    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((72, 72), "alice@example.com")
        page.insert_text((72, 100), "bob@example.com")
        pdf.save(source)

    limits = Limits(10485760, 100, 1000000)

    upload = validate_upload(
        "invoice.pdf",
        source.read_bytes(),
        limits,
    )

    findings, _ = scan_file(
        source,
        "pdf",
        limits,
        app.config["KEYWORDS"] or [],
        app.config["MIN_CONFIDENCE"],
        app.config["HMAC_KEY"],
    )

    assert len(findings) >= 2

    with app.app_context():
        document_id, scan_id = retain_pdf_for_redaction(
            get_db(),
            source,
            app.config["STORAGE_DIR"],
            upload,
            findings,
            utc_now(),
            ruleset_version=policy_ruleset_version(
                refresh_policy(app.config),
                app.config["MIN_CONFIDENCE"],
            ),
        )

    return app, document_id, scan_id, findings, source


def test_selective_redaction_and_download(retained_document):

    app, document_id, scan_id, findings, source = retained_document
    client = app.test_client()

    original_bytes = source.read_bytes()

    selected = min(findings, key=lambda f: f.char_start)

    response = client.post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": scan_id,
            "finding_ids": selected.id,
        },
    )

    assert response.status_code == 303

    location = response.headers["Location"]
    redaction_id = location.rsplit("/", 1)[-1]

    with app.app_context():
        result = get_redaction(get_db(), redaction_id)
        assert result["status"] == "verified"

    result_page = client.get(location)

    assert result_page.status_code == 200
    assert b"Verification successful" in result_page.data

    download = client.get(location + "/download")

    assert download.status_code == 200
    assert download.mimetype == "application/pdf"
    assert "invoice__SANITIZED.pdf" in download.headers["Content-Disposition"]
    assert download.headers["Cache-Control"] == "no-store"

    with pymupdf.open(
        stream=download.data,
        filetype="pdf",
    ) as pdf:
        text = "".join(page.get_text() for page in pdf)

    assert "alice@example.com" not in text
    assert "bob@example.com" in text
    assert source.read_bytes() == original_bytes


def test_no_selection_rejected(retained_document):

    app, document_id, scan_id, _, _ = retained_document

    response = app.test_client().post(
        f"/documents/{document_id}/redactions",
        data={"scan_id": scan_id},
    )

    assert response.status_code == 400


def test_invalid_finding_rejected(retained_document):

    app, document_id, scan_id, _, _ = retained_document

    response = app.test_client().post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": scan_id,
            "finding_ids": "invalid-finding-id",
        },
    )

    assert response.status_code == 400


def test_unknown_download_rejected(retained_document):

    app, _, _, _, _ = retained_document

    response = app.test_client().get("/redactions/nonexistent/download")

    assert response.status_code == 404


def test_delete_document_and_sanitized_copy(retained_document):

    app, document_id, scan_id, findings, source = retained_document
    client = app.test_client()

    response = client.post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": scan_id,
            "finding_ids": findings[0].id,
        },
    )

    assert response.status_code == 303

    location = response.headers["Location"]

    storage = Path(app.config["STORAGE_DIR"])

    assert len(list((storage / "originals").glob("*.pdf"))) == 1
    assert len(list((storage / "sanitized").glob("*.pdf"))) == 1

    response = client.post(f"/documents/{document_id}/delete")

    assert response.status_code == 303

    assert not list((storage / "originals").glob("*.pdf"))
    assert not list((storage / "sanitized").glob("*.pdf"))

    with app.app_context():
        conn = get_db()

        for table in (
            "documents",
            "scans",
            "findings",
            "redactions",
            "redaction_items",
        ):
            count = conn.execute(
                {
                    "documents": "SELECT COUNT(*) FROM documents",
                    "scans": "SELECT COUNT(*) FROM scans",
                    "findings": "SELECT COUNT(*) FROM findings",
                    "redactions": "SELECT COUNT(*) FROM redactions",
                    "redaction_items": "SELECT COUNT(*) FROM redaction_items",
                }[table]
            ).fetchone()[0]

            assert count == 0

    assert client.get(location).status_code == 404
    assert client.get(location + "/download").status_code == 404


def test_delete_unknown_document(retained_document):

    app, _, _, _, _ = retained_document

    response = app.test_client().post("/documents/nonexistent/delete")

    assert response.status_code == 404


def test_same_keyword_on_two_pages(app_factory, tmp_path):

    app = app_factory(WTF_CSRF_ENABLED=False)
    source = tmp_path / "repeated_keyword.pdf"

    with pymupdf.open() as pdf:
        for _ in range(2):
            page = pdf.new_page()
            page.insert_text((72, 72), "Salary: 5000 EUR")
        pdf.save(source)

    limits = Limits(10485760, 100, 1000000)

    upload = validate_upload(
        source.name,
        source.read_bytes(),
        limits,
    )

    app.config["KEYWORDS"] = ["salary"]

    findings, _ = scan_file(
        source,
        "pdf",
        limits,
        app.config["KEYWORDS"],
        app.config["MIN_CONFIDENCE"],
        app.config["HMAC_KEY"],
    )

    assert len(findings) == 4

    assert {(f.page_number, f.rule_id) for f in findings} == {
        (1, "keyword.custom"),
        (2, "keyword.custom"),
        (1, "keyword.salary_amount"),
        (2, "keyword.salary_amount"),
    }

    with app.app_context():
        document_id, scan_id = retain_pdf_for_redaction(
            get_db(),
            source,
            app.config["STORAGE_DIR"],
            upload,
            findings,
            utc_now(),
            ruleset_version=policy_ruleset_version(
                refresh_policy(app.config),
                app.config["MIN_CONFIDENCE"],
            ),
        )

    selected = next(f for f in findings if f.page_number == 1 and f.rule_id == "keyword.custom")

    client = app.test_client()

    response = client.post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": scan_id,
            "finding_ids": selected.id,
        },
    )

    assert response.status_code == 303

    download = client.get(response.headers["Location"] + "/download")

    assert download.status_code == 200

    with pymupdf.open(
        stream=download.data,
        filetype="pdf",
    ) as pdf:
        assert "salary" not in pdf[0].get_text().lower()
        assert "salary" in pdf[1].get_text().lower()

        assert "5000 EUR" in pdf[0].get_text()
        assert "5000 EUR" in pdf[1].get_text()

    with pymupdf.open(source) as original:
        assert "salary" in original[0].get_text().lower()
        assert "salary" in original[1].get_text().lower()


def test_retained_document_listing(retained_document):

    app, document_id, _, _, _ = retained_document

    response = app.test_client().get("/documents")

    assert response.status_code == 200
    assert b"invoice.pdf" in response.data
    assert document_id.encode() in response.data
    assert b"alice@example.com" not in response.data
    assert b"bob@example.com" not in response.data
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("status", ["incomplete", "failed"])
def test_unverified_download_blocked(retained_document, status):

    from uuid import uuid4

    from securewaste.db.repositories import insert_redaction

    app, document_id, scan_id, _, source = retained_document

    redaction_id = str(uuid4())
    output_name = redaction_id + ".pdf"

    output = Path(app.config["STORAGE_DIR"]) / "sanitized" / output_name

    # Even if a file exists, an unverified result
    # must never be downloadable.
    output.write_bytes(source.read_bytes())

    with app.app_context():
        conn = get_db()

        with conn:
            insert_redaction(
                conn,
                redaction_id,
                document_id,
                scan_id,
                output_name,
                status,
                0,
                0,
                utc_now(),
            )

    response = app.test_client().get(f"/redactions/{redaction_id}/download")

    assert response.status_code == 404
    assert response.mimetype != "application/pdf"


def test_invalid_scan_rejected(retained_document):

    app, document_id, _, findings, _ = retained_document

    response = app.test_client().post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": "invalid-scan",
            "finding_ids": findings[0].id,
        },
    )

    assert response.status_code == 409


def test_redaction_requires_csrf(retained_document):

    app, document_id, scan_id, findings, _ = retained_document

    app.config["WTF_CSRF_ENABLED"] = True

    response = app.test_client().post(
        f"/documents/{document_id}/redactions",
        data={
            "scan_id": scan_id,
            "finding_ids": findings[0].id,
        },
    )

    assert response.status_code == 400

    storage = Path(app.config["STORAGE_DIR"])
    assert not list((storage / "sanitized").glob("*.pdf"))


def test_deletion_requires_csrf(retained_document):

    app, document_id, _, _, _ = retained_document

    app.config["WTF_CSRF_ENABLED"] = True

    response = app.test_client().post(f"/documents/{document_id}/delete")

    assert response.status_code == 400

    storage = Path(app.config["STORAGE_DIR"])
    assert len(list((storage / "originals").glob("*.pdf"))) == 1

    assert app.test_client().get(f"/documents/{document_id}/redact").status_code == 200
