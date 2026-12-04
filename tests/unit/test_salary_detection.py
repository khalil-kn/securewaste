"""Regression tests for contextual salary detection and redaction."""

import pymupdf
import pytest

from securewaste.core.detection.rules.salary import SalaryRule
from securewaste.core.extraction import PageText
from securewaste.core.upload import Limits
from securewaste.services.detect_service import detect_pages
from securewaste.services.pdf_redaction_workflow import process_pdf_redaction_result

KEY = b"synthetic-salary-test-key"
KEYWORDS = ["salary", "salaire"]

LIMITS = Limits(
    max_bytes=10 * 1024 * 1024,
    max_pdf_pages=100,
    max_extracted_chars=1000000,
)


@pytest.mark.parametrize(
    ("text", "amount"),
    [
        ("Salary: 3500 TND", "3500 TND"),
        ("Monthly salary: \u20ac4,500", "\u20ac4,500"),
        ("Salaire : 2 500 DT", "2 500 DT"),
        ("Annual salary: $85,000", "$85,000"),
        ("Annual salary: \u00a385,000", "\u00a385,000"),
        ("R\u00e9mun\u00e9ration : 3500 TND", "3500 TND"),
    ],
)
def test_salary_detection_and_privacy(text, amount):
    page = PageText(page_number=1, text=text)
    candidates = SalaryRule().find(page)

    assert len(candidates) == 1
    assert candidates[0].raw_value == amount

    findings = detect_pages([page], KEYWORDS, 0.30, KEY)

    salary = [f for f in findings if f.rule_id == "keyword.salary_amount"]

    assert len(salary) == 1
    assert salary[0].masked_value == "\u2022" * 8

    for finding in findings:
        assert amount not in finding.masked_value
        assert amount not in finding.context


@pytest.mark.parametrize(
    "text",
    [
        "Invoice: 3500 TND",
        "Salary adjustments are confidential",
        "Employee ID: 3500",
        "Budget: 85000 USD",
        "Salary review meeting tomorrow",
    ],
)
def test_salary_false_positives(text):
    page = PageText(page_number=1, text=text)
    assert SalaryRule().find(page) == []


@pytest.mark.parametrize("select_label", [True, False])
def test_salary_pdf_redaction(tmp_path, select_label):
    source = tmp_path / "original.pdf"
    output = tmp_path / "sanitized.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "Salary: 3500 TND")
        page.insert_text((72, 100), "Invoice: 1200 TND")
        document.save(source)

    original_bytes = source.read_bytes()

    with pymupdf.open(source) as document:
        pages = [PageText(page_number=1, text=document[0].get_text())]

    findings = detect_pages(pages, KEYWORDS, 0.30, KEY)

    selected = [
        f for f in findings if f.rule_id == "keyword.salary_amount" or (select_label and f.rule_id == "keyword.custom")
    ]

    assert any(f.rule_id == "keyword.salary_amount" for f in selected)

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
        text = document[0].get_text()

    assert "3500" not in text
    assert "1200 TND" in text

    if select_label:
        assert "Salary" not in text
    else:
        assert "Salary" in text
