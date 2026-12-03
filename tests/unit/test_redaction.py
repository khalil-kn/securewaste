from pathlib import Path

import pymupdf

from securewaste.core.redaction import RedactionTarget, redact


def make_pdf(path: Path, pages: list[list[str]]) -> None:
    with pymupdf.open() as document:
        for lines in pages:
            page = document.new_page()
            for index, line in enumerate(lines):
                page.insert_text((72, 100 + index * 30), line)
        document.save(path)


def read_pdf(path: Path) -> str:
    with pymupdf.open(path) as document:
        return "\n".join(page.get_text("text") for page in document)


def test_sensitive_email_is_removed(tmp_path):
    src = tmp_path / "original.pdf"
    dst = tmp_path / "redacted.pdf"
    make_pdf(src, [["Email: test@example.com", "Department: Finance"]])

    result = redact(src, dst, [RedactionTarget("email-1", 1, "test@example.com")])

    assert result.status == "verified"
    assert dst.exists()
    assert "test@example.com" not in read_pdf(dst)
    assert "Finance" in read_pdf(dst)
    assert "test@example.com" in read_pdf(src)


def test_missing_value_prevents_export(tmp_path):
    src = tmp_path / "original.pdf"
    dst = tmp_path / "redacted.pdf"
    make_pdf(src, [["Department: Finance"]])

    result = redact(src, dst, [RedactionTarget("email-2", 1, "missing@example.com")])

    assert result.status == "incomplete"
    assert result.unmappable == [(1, "email-2")]
    assert not dst.exists()


def test_repeated_email_is_removed(tmp_path):
    src = tmp_path / "original.pdf"
    dst = tmp_path / "redacted.pdf"
    make_pdf(
        src,
        [
            [
                "Email: test@example.com",
                "Contact: test@example.com",
            ]
        ],
    )

    result = redact(src, dst, [RedactionTarget("email-3", 1, "test@example.com")])

    assert result.status == "verified"
    assert "test@example.com" not in read_pdf(dst)


def test_multipage_redaction(tmp_path):
    src = tmp_path / "original.pdf"
    dst = tmp_path / "redacted.pdf"
    make_pdf(
        src,
        [
            ["Employee: alice@example.com"],
            ["Department: Finance"],
            ["Manager: bob@example.com"],
        ],
    )

    result = redact(
        src,
        dst,
        [
            RedactionTarget("email-4", 1, "alice@example.com"),
            RedactionTarget("email-5", 3, "bob@example.com"),
        ],
    )

    assert result.status == "verified"
    text = read_pdf(dst)
    assert "alice@example.com" not in text
    assert "bob@example.com" not in text
    assert "Finance" in text


def test_original_cannot_be_overwritten(tmp_path):
    src = tmp_path / "original.pdf"
    make_pdf(src, [["Email: test@example.com"]])
    original_bytes = src.read_bytes()

    result = redact(src, src, [RedactionTarget("email-6", 1, "test@example.com")])

    assert result.status == "failed"
    assert src.read_bytes() == original_bytes


def test_existing_destination_is_not_overwritten(tmp_path):
    src = tmp_path / "original.pdf"
    dst = tmp_path / "existing.pdf"

    make_pdf(src, [["Email: test@example.com"]])
    make_pdf(dst, [["Existing confidential document"]])
    original_destination = dst.read_bytes()

    result = redact(src, dst, [RedactionTarget("email-7", 1, "test@example.com")])

    assert result.status == "failed"
    assert dst.read_bytes() == original_destination
