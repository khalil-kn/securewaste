"""Tests for independent PDF redaction verification."""

import pymupdf

from securewaste.core.extraction import PageText
from securewaste.core.upload import Limits
from securewaste.services.detect_service import detect_pages
from securewaste.services.redaction_verification import verify_selected_findings


KEY = b"synthetic-test-key-for-verification"

LIMITS = Limits(
    max_bytes=10 * 1024 * 1024,
    max_pdf_pages=100,
    max_extracted_chars=1000000,
)


def make_pdf(path, text):
    with pymupdf.open() as document:
        page = document.new_page()
        if text:
            page.insert_text((72, 72), text)
        document.save(path)


def selected_findings():
    return detect_pages(
        [PageText(page_number=1, text="alice@example.com")],
        [],
        0.0,
        KEY,
    )


def test_selected_value_still_present(tmp_path):
    output = tmp_path / "output.pdf"
    make_pdf(output, "alice@example.com")

    selected = selected_findings()
    assert len(selected) == 1

    remaining = verify_selected_findings(
        output, selected, LIMITS, [], KEY
    )

    assert remaining == [(selected[0].page_number, selected[0].value_hmac)]


def test_selected_value_removed(tmp_path):
    output = tmp_path / "output.pdf"
    make_pdf(output, "Public information")

    remaining = verify_selected_findings(
        output, selected_findings(), LIMITS, [], KEY
    )

    assert remaining == []


def test_unselected_value_does_not_block_verification(tmp_path):
    output = tmp_path / "output.pdf"
    make_pdf(output, "bob@example.com")

    remaining = verify_selected_findings(
        output, selected_findings(), LIMITS, [], KEY
    )

    assert remaining == []


def test_completely_redacted_pdf(tmp_path):
    output = tmp_path / "output.pdf"
    make_pdf(output, "")

    remaining = verify_selected_findings(
        output, selected_findings(), LIMITS, [], KEY
    )

    assert remaining == []
