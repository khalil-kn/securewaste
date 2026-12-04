"""Regression tests for explicit credential detection."""

import pymupdf
import pytest

from securewaste.core.detection.rules.secret import SecretRule
from securewaste.core.extraction import PageText
from securewaste.core.upload import Limits
from securewaste.services.detect_service import detect_pages
from securewaste.services.pdf_redaction_workflow import process_pdf_redaction_result


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=abcdefgh1234", "abcdefgh1234"),
        ("password=abcdefgh", "abcdefgh"),
        ("password=Abcdef123!", "Abcdef123!"),
        ("password=Abc123!xyz;Extra", "Abc123!xyz;Extra"),
        ("password=Abc123!xyz,Extra", "Abc123!xyz,Extra"),
        ("DB_PASSWORD=abcdefgh1234", "abcdefgh1234"),
        ("REDIS_PASS=abcdefgh1234", "abcdefgh1234"),
        ("password\t=\tabcdefgh1234", "abcdefgh1234"),
    ],
)
def test_explicit_secret_detected_once_and_in_full(text, expected):
    findings = SecretRule().find(PageText(page_number=1, text=text))

    assert len(findings) == 1
    assert findings[0].raw_value == expected

    finding = findings[0]
    assert text[finding.char_start : finding.char_end] == expected


KEY = b"synthetic-secret-regression-key"
KEYWORDS = ["password", "confidential"]

LIMITS = Limits(
    max_bytes=10 * 1024 * 1024,
    max_pdf_pages=100,
    max_extracted_chars=1000000,
)

SECRET_CASES = [
    ("password=abcdefgh1234", "abcdefgh1234"),
    ("password=abcdefgh", "abcdefgh"),
    ("password=Abcdef123!", "Abcdef123!"),
    ("password=Abc123!xyz;Extra", "Abc123!xyz;Extra"),
    ("password=Abc123!xyz,Extra", "Abc123!xyz,Extra"),
    ("DB_PASSWORD=abcdefgh1234", "abcdefgh1234"),
    ("REDIS_PASS=abcdefgh1234", "abcdefgh1234"),
    ("DB_PASSWORD=SimplePassword", "SimplePassword"),
]


@pytest.mark.parametrize(("text", "expected"), SECRET_CASES)
def test_secret_masking_privacy(text, expected):
    page = PageText(
        page_number=1,
        text=f"CONFIDENTIAL\n{text}\nContact admin@example.tn",
    )

    findings = detect_pages([page], KEYWORDS, 0.30, KEY)

    secrets = [f for f in findings if f.rule_id == "secret.pattern"]

    assert len(secrets) == 1
    assert secrets[0].masked_value == "\u2022" * 8

    for finding in findings:
        assert expected not in finding.masked_value
        assert expected not in finding.context


@pytest.mark.parametrize(("text", "expected"), SECRET_CASES)
def test_secret_pdf_redaction(tmp_path, text, expected):
    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), text)
        page.insert_text((72, 100), "Public project information")
        page.insert_text((72, 128), expected)
        document.save(source)

    original_bytes = source.read_bytes()

    with pymupdf.open(source) as document:
        pages = [PageText(page_number=1, text=document[0].get_text())]

    findings = detect_pages(pages, KEYWORDS, 0.30, KEY)

    selected = [f for f in findings if f.rule_id == "secret.pattern"]

    assert len(selected) == 1

    result = process_pdf_redaction_result(
        source,
        output,
        pages,
        selected,
        KEYWORDS,
        0.30,
        KEY,
        LIMITS,
    )

    assert result.status == "verified"
    assert output.exists()
    assert source.read_bytes() == original_bytes

    with pymupdf.open(output) as document:
        extracted = document[0].get_text()
        assert not document[0].search_for(expected)

    assert expected not in extracted
    assert "Public project information" in extracted
    assert text.split("=")[0] in extracted
