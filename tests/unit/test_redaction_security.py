"""Security tests for unsupported PDF structures."""

from pathlib import Path

import pymupdf

from securewaste.core.redaction import RedactionTarget, redact


def test_pdf_with_embedded_attachment_is_rejected(tmp_path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")

    document.embfile_add(
        "secret.txt",
        b"Sensitive information that must not be exported",
    )

    document.save(source)
    document.close()

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status != "verified"
    assert not output.exists()


def test_pdf_with_annotation_is_rejected(tmp_path):
    source = tmp_path / "annotated.pdf"
    output = tmp_path / "redacted.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")

    annotation = page.add_text_annot(
        (100, 100),
        "Confidential employee salary: 9000",
    )
    annotation.update()

    document.save(source)
    document.close()

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status != "verified"
    assert not output.exists()


def test_pdf_with_form_field_is_rejected(tmp_path):
    source = tmp_path / "form.pdf"
    output = tmp_path / "redacted.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")

    widget = pymupdf.Widget()
    widget.field_name = "employee_secret"
    widget.field_type = pymupdf.PDF_WIDGET_TYPE_TEXT
    widget.field_value = "Confidential employee salary: 9000"
    widget.rect = pymupdf.Rect(72, 100, 300, 125)

    page.add_widget(widget)

    document.save(source)
    document.close()

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status != "verified"
    assert not output.exists()


def test_pdf_with_image_is_rejected(tmp_path):
    source = tmp_path / "image.pdf"
    output = tmp_path / "redacted.pdf"

    image_doc = pymupdf.open()
    image_page = image_doc.new_page(width=100, height=100)
    image_page.draw_rect(
        pymupdf.Rect(10, 10, 90, 90),
        color=(1, 0, 0),
        fill=(1, 0, 0),
    )
    image_bytes = image_page.get_pixmap().tobytes("png")
    image_doc.close()

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")
    page.insert_image(
        pymupdf.Rect(72, 100, 172, 200),
        stream=image_bytes,
    )

    document.save(source)
    document.close()

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status != "verified"
    assert not output.exists()


def test_existing_destination_is_preserved(tmp_path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "existing.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")
    document.save(source)
    document.close()

    original_content = b"DO NOT OVERWRITE THIS FILE"
    output.write_bytes(original_content)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status == "failed"
    assert output.read_bytes() == original_content


def test_destination_created_during_processing_is_preserved(tmp_path, monkeypatch):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "alice@example.com")
    document.save(source)
    document.close()

    original_open = Path.open
    competing_content = b"CREATED BY ANOTHER PROCESS"
    triggered = False

    def simulate_race(self, mode="r", *args, **kwargs):
        nonlocal triggered

        if self == output and mode == "xb" and not triggered:
            triggered = True
            output.write_bytes(competing_content)

        return original_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", simulate_race)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert triggered
    assert result.status != "verified"
    assert output.read_bytes() == competing_content


def test_interrupted_output_write_is_cleaned_up(tmp_path, monkeypatch):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        document.save(source)

    original_bytes = source.read_bytes()
    original_open = Path.open
    interrupted = False

    class FailingWriter:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def __enter__(self):
            self.wrapped.__enter__()
            return self

        def __exit__(self, *args):
            return self.wrapped.__exit__(*args)

        def write(self, data):
            nonlocal interrupted
            self.wrapped.write(data[:10])
            interrupted = True
            raise OSError("Simulated disk write failure")

    def simulate_write_failure(self, mode="r", *args, **kwargs):
        file = original_open(self, mode, *args, **kwargs)

        if self == output and mode == "xb":
            return FailingWriter(file)

        return file

    monkeypatch.setattr(Path, "open", simulate_write_failure)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert interrupted
    assert result.status == "failed"
    assert not output.exists()
    assert source.read_bytes() == original_bytes
    assert not list(tmp_path.glob(".redaction-*.pdf"))


def test_pdf_with_links_is_rejected(tmp_path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        page.insert_link(
            {
                "kind": pymupdf.LINK_URI,
                "from": pymupdf.Rect(72, 90, 200, 110),
                "uri": "https://example.com/?token=synthetic-secret",
            }
        )
        document.save(source)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status == "failed"
    assert not output.exists()


def test_pdf_with_invisible_text_is_rejected(tmp_path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        page.insert_text(
            (72, 100),
            "hidden sensitive information",
            render_mode=3,
        )
        document.save(source)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status == "failed"
    assert not output.exists()


def test_pdf_with_optional_content_is_rejected(tmp_path):
    source = tmp_path / "original.pdf"
    output = tmp_path / "redacted.pdf"

    with pymupdf.open() as document:
        layer = document.add_ocg("Hidden layer", on=False)
        page = document.new_page()
        page.insert_text((72, 72), "alice@example.com")
        page.insert_text(
            (72, 100),
            "hidden sensitive information",
            oc=layer,
        )
        document.save(source)

    result = redact(
        source,
        output,
        [RedactionTarget("finding-1", 1, "alice@example.com")],
    )

    assert result.status == "failed"
    assert not output.exists()
