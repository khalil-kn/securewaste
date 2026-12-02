"""Integration tests for original PDF retention."""

import pymupdf
import pytest

from securewaste.core.upload import Limits, validate_upload
from securewaste.core.extraction import PageText
from securewaste.services.detect_service import detect_pages
from securewaste.services.scan_persistence import utc_now
from securewaste.services.redaction_retention import retain_pdf_for_redaction
from securewaste.db.repositories import get_document, list_findings


def make_input(tmp_path):
    source = tmp_path / "input.pdf"

    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((72, 72), "alice@example.com")
        pdf.save(source)

    upload = validate_upload(
        "input.pdf",
        source.read_bytes(),
        Limits(10485760, 100, 1000000),
    )

    findings = detect_pages(
        [PageText(1, "alice@example.com")],
        [],
        0.0,
        b"synthetic-test-key",
    )

    return source, upload, findings


def test_retention_preserves_original(db, tmp_path):
    source, upload, findings = make_input(tmp_path)
    storage = tmp_path / "retained"

    document_id, scan_id = retain_pdf_for_redaction(
        db, source, storage, upload, findings, utc_now()
    )

    original = storage / "originals" / upload.stored_name

    assert original.exists()
    assert original.read_bytes() == source.read_bytes()
    assert get_document(db, document_id)["sha256"] == upload.sha256
    assert len(list_findings(db, scan_id)) == 1


def test_database_failure_removes_retained_file(
    db, tmp_path, monkeypatch
):
    source, upload, findings = make_input(tmp_path)
    storage = tmp_path / "retained"

    def fail(*args, **kwargs):
        raise RuntimeError("Synthetic database failure")

    monkeypatch.setattr(
        "securewaste.services.redaction_retention.persist_completed_scan",
        fail,
    )

    with pytest.raises(RuntimeError):
        retain_pdf_for_redaction(
            db, source, storage, upload, findings, utc_now()
        )

    assert source.exists()
    assert not (storage / "originals" / upload.stored_name).exists()


def test_existing_original_cannot_be_overwritten(db, tmp_path):
    source, upload, findings = make_input(tmp_path)
    storage = tmp_path / "retained"

    directory = storage / "originals"
    directory.mkdir(parents=True)

    existing = directory / upload.stored_name
    existing.write_bytes(b"existing file")

    with pytest.raises(FileExistsError):
        retain_pdf_for_redaction(
            db, source, storage, upload, findings, utc_now()
        )

    assert existing.read_bytes() == b"existing file"
