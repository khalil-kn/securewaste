"""Tests for request-local redaction target generation."""

from securewaste.core.extraction import PageText
from securewaste.services.detect_service import detect_pages
from securewaste.services.redaction_service import build_redaction_targets


KEY = b"synthetic-test-key"


def prepare(text, keywords=None, min_confidence=0.5):
    keywords = keywords or []
    pages = [PageText(page_number=1, text=text)]

    findings = detect_pages(
        pages,
        keywords,
        min_confidence,
        KEY,
    )

    targets = build_redaction_targets(
        pages,
        keywords,
        min_confidence,
        KEY,
        findings,
    )

    return findings, targets


def test_email_target():
    findings, targets = prepare("Contact: alice@example.com")

    assert len(findings) == 1
    assert len(targets) == 1
    assert targets[0].value == "alice@example.com"
    assert targets[0].page_number == 1
    assert "alice@example.com" not in findings[0].masked_value


def test_repeated_email_creates_one_target():
    findings, targets = prepare(
        "alice@example.com and alice@example.com"
    )

    assert len(findings) == 1
    assert findings[0].occurrences == 2
    assert len(targets) == 1


def test_multiple_sensitive_values():
    findings, targets = prepare(
        "Email: alice@example.com Phone: 98123456"
    )

    values = {target.value for target in targets}

    assert "alice@example.com" in values
    assert "98123456" in values


def test_keyword_target():
    findings, targets = prepare(
        "This document contains CONFIDENTIAL information",
        keywords=["confidential"],
    )

    assert any(
        target.value == "CONFIDENTIAL"
        for target in targets
    )


def test_no_findings_no_targets():
    findings, targets = prepare("Public information only.")

    assert findings == []
    assert targets == []


def test_low_confidence_excluded():
    findings, targets = prepare(
        "Phone: 98123456",
        min_confidence=0.9,
    )

    assert findings == []
    assert targets == []


def test_multipage_targets():
    pages = [
        PageText(page_number=1, text="alice@example.com"),
        PageText(page_number=2, text="Public information"),
        PageText(page_number=3, text="bob@example.com"),
    ]

    findings = detect_pages(pages, [], 0.5, KEY)
    targets = build_redaction_targets(
        pages, [], 0.5, KEY, findings
    )

    assert len(targets) == 2
    assert {t.page_number for t in targets} == {1, 3}
