"""Integration tests for SCRUM-25/26 and SCRUM-46."""

import pymupdf
import pytest

from securewaste.core.upload import Limits
from securewaste.services.detect_service import scan_file
from securewaste.services.pdf_redaction_workflow import (
    process_pdf_redaction_result,
)

HMAC_KEY = b"test-only-hmac-key"


@pytest.mark.parametrize(
    ("text", "raw", "rule_id"),
    [
        (
            "Card: 4111 1111 1111 1111",
            "4111 1111 1111 1111",
            "payment_card.luhn",
        ),
        (
            "IBAN: TN59 1000 6035 1835 9847 8831",
            "TN59 1000 6035 1835 9847 8831",
            "iban.mod97",
        ),
        (
            "password: D7v!q9Lz#2Kp",
            "D7v!q9Lz#2Kp",
            "secret.pattern",
        ),
        (
            "CONFIDENTIAL",
            "CONFIDENTIAL",
            "label.marking",
        ),
    ],
)
def test_new_detection_rule_pdf_redaction(tmp_path, text, raw, rule_id):
    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), text)
        page.insert_text((72, 110), "Public information")
        document.save(source)

    original_bytes = source.read_bytes()

    limits = Limits(
        max_bytes=10 * 1024 * 1024,
        max_pdf_pages=100,
        max_extracted_chars=100000,
    )

    findings, pages = scan_file(
        source,
        "pdf",
        limits,
        [],
        0.3,
        HMAC_KEY,
    )

    selected = [finding for finding in findings if finding.rule_id == rule_id]

    assert selected, f"Missing detection rule: {rule_id}"

    result = process_pdf_redaction_result(
        source,
        output,
        pages,
        selected,
        [],
        0.3,
        HMAC_KEY,
        limits,
    )

    assert result.status == "verified"
    assert output.exists()

    with pymupdf.open(output) as document:
        extracted = document[0].get_text()
        assert raw not in extracted
        assert document[0].search_for(raw) == []
        assert "Public information" in extracted

    assert source.read_bytes() == original_bytes
