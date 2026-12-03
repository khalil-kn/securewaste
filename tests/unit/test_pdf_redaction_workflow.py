"""Tests for the PDF redaction workflow."""

from pathlib import Path

import pymupdf

from securewaste.core.upload import Limits
from securewaste.services.detect_service import scan_file
from securewaste.services.pdf_redaction_workflow import process_pdf_redaction

KEY = b"synthetic-test-key"


def test_pdf_redaction_workflow(tmp_path: Path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "Contact alice@example.com")
    document.save(source)
    document.close()

    limits = Limits(
        max_bytes=10 * 1024 * 1024,
        max_pdf_pages=100,
        max_extracted_chars=2_000_000,
    )

    findings, pages = scan_file(
        source,
        "pdf",
        limits,
        [],
        0.5,
        KEY,
    )

    success = process_pdf_redaction(
        source,
        output,
        pages,
        findings,
        [],
        0.5,
        KEY,
    )

    assert success is True
    assert output.exists()

    with pymupdf.open(output) as verified:
        assert "alice@example.com" not in verified[0].get_text()
        assert verified[0].search_for("alice@example.com") == []

    with pymupdf.open(source) as original:
        assert "alice@example.com" in original[0].get_text()


def test_workflow_blocks_failed_verification(tmp_path, monkeypatch):
    import pymupdf

    from securewaste.core.extraction import PageText
    from securewaste.core.upload import Limits
    from securewaste.services import pdf_redaction_workflow as workflow
    from securewaste.services.detect_service import detect_pages

    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"
    key = b"synthetic-test-key"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        document.save(source)

    pages = [PageText(1, "alice@example.com")]
    findings = detect_pages(pages, [], 0.0, key)

    assert len(findings) == 1

    original_bytes = source.read_bytes()
    verification_called = False

    def simulate_failed_verification(*args, **kwargs):
        nonlocal verification_called
        verification_called = True
        return [(findings[0].page_number, findings[0].value_hmac)]

    monkeypatch.setattr(
        workflow,
        "verify_selected_findings",
        simulate_failed_verification,
    )

    result = workflow.process_pdf_redaction_result(
        source,
        output,
        pages,
        findings,
        [],
        0.0,
        key,
        Limits(
            max_bytes=10485760,
            max_pdf_pages=100,
            max_extracted_chars=1000000,
        ),
    )

    assert verification_called
    assert result.status == "incomplete"
    assert result.still_present == [(findings[0].page_number, findings[0].value_hmac)]
    assert not output.exists()
    assert source.read_bytes() == original_bytes
    assert not list(tmp_path.glob(".verify-*"))


def test_workflow_reports_unmappable_findings(tmp_path):
    import pymupdf

    from securewaste.core.extraction import PageText
    from securewaste.core.upload import Limits
    from securewaste.services.detect_service import detect_pages
    from securewaste.services.pdf_redaction_workflow import (
        process_pdf_redaction_result,
    )

    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"
    key = b"synthetic-test-key"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "Public information")
        document.save(source)

    findings = detect_pages([PageText(1, "alice@example.com")], [], 0.0, key)

    assert len(findings) == 1

    result = process_pdf_redaction_result(
        source,
        output,
        [PageText(1, "Public information")],
        findings,
        [],
        0.0,
        key,
        Limits(
            max_bytes=10485760,
            max_pdf_pages=100,
            max_extracted_chars=1000000,
        ),
    )

    assert result.status == "incomplete"
    assert (findings[0].page_number, findings[0].value_hmac) in result.unmappable
    assert not output.exists()


def test_workflow_preserves_unselected_value(tmp_path):
    import pymupdf

    from securewaste.core.extraction import PageText
    from securewaste.core.upload import Limits
    from securewaste.services.detect_service import detect_pages
    from securewaste.services.pdf_redaction_workflow import (
        process_pdf_redaction_result,
    )

    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"
    key = b"synthetic-test-key"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        page.insert_text((72, 110), "bob@example.com")
        document.save(source)

    pages = [PageText(1, "alice@example.com\nbob@example.com")]

    selected = detect_pages([PageText(1, "alice@example.com")], [], 0.0, key)

    assert len(selected) == 1

    result = process_pdf_redaction_result(
        source,
        output,
        pages,
        selected,
        [],
        0.0,
        key,
        Limits(
            max_bytes=10485760,
            max_pdf_pages=100,
            max_extracted_chars=1000000,
        ),
    )

    assert result.status == "verified"
    assert output.exists()

    with pymupdf.open(output) as document:
        text = document[0].get_text()

    assert "alice@example.com" not in text
    assert "bob@example.com" in text
