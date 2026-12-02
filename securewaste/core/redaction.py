
"""Opt-in PDF redaction. Raw target values must remain request-local."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import pymupdf


@dataclass(frozen=True)
class RedactionTarget:
    finding_id: str
    page_number: int
    value: str


@dataclass
class RedactionResult:
    status: str
    redacted: list[tuple[int, str]] = field(default_factory=list)
    unmappable: list[tuple[int, str]] = field(default_factory=list)
    still_present: list[tuple[int, str]] = field(default_factory=list)


def redact(src: Path, dst: Path, targets: list[RedactionTarget]) -> RedactionResult:
    """Remove selected PDF text and export only after verification."""
    src, dst = Path(src), Path(dst)
    result = RedactionResult(status="failed")

    if (
        not targets
        or src.resolve() == dst.resolve()
        or dst.exists()
    ):
        return result

    temporary_path = None

    try:
        with pymupdf.open(src) as document:
            if document.is_encrypted:
                return result

            # Fail closed: embedded attachments may contain sensitive data
            # that cannot be verified by page-text redaction.
            if document.embfile_count() > 0:
                return result

            # Reject annotations and interactive form fields.
            # Their contents are not covered by page-text verification.
            for page in document:
                if page.first_annot is not None:
                    return result
                if page.first_widget is not None:
                    return result

                # Reject raster images because their contents
                # cannot be verified by text-based detection.
                if page.get_images(full=True) or page.get_image_info():
                    return result

                # Reject links containing potentially sensitive data.
                if page.get_links():
                    return result

                # Reject invisible text.
                if any(span.get("type") == 3 for span in page.get_texttrace()):
                    return result

            # Reject optional content groups (PDF layers).
            if document.get_ocgs():
                return result

            for target in targets:
                if not target.value or not 1 <= target.page_number <= len(document):
                    result.unmappable.append((target.page_number, target.finding_id))
                    continue

                page = document[target.page_number - 1]
                rectangles = page.search_for(target.value)

                if not rectangles:
                    result.unmappable.append((target.page_number, target.finding_id))
                    continue

                for rect in rectangles:
                    page.add_redact_annot(rect, fill=(0, 0, 0))

                result.redacted.append((target.page_number, target.finding_id))

            if result.unmappable:
                result.status = "incomplete"
                return result

            for page in document:
                page.apply_redactions()

            document.set_metadata({})
            document.del_xml_metadata()

            # Create temporary output in the destination directory.
            # Do not publish an unverified PDF.
            with tempfile.NamedTemporaryFile(
                suffix=".pdf",
                prefix=".redaction-",
                dir=dst.parent,
                delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)

            document.save(
                temporary_path,
                garbage=4,
                deflate=True,
                clean=True,
            )

        # Reopen and verify that target values are no longer extractable.
        with pymupdf.open(temporary_path) as verified:
            for target in targets:
                page = verified[target.page_number - 1]
                text = page.get_text("text")

                if target.value in text or page.search_for(target.value):
                    result.still_present.append((target.page_number, target.finding_id))

        if result.still_present:
            result.status = "incomplete"
            return result

        # Publish without overwriting an existing destination.
        # Track ownership so cleanup never deletes someone else's file.
        destination_created = False

        try:
            with dst.open("xb") as destination_file:
                destination_created = True
                with temporary_path.open("rb") as source_file:
                    while True:
                        chunk = source_file.read(1024 * 1024)
                        if not chunk:
                            break
                        destination_file.write(chunk)
        except BaseException:
            if destination_created:
                dst.unlink(missing_ok=True)
            raise

        result.status = "verified"
        return result

    except (OSError, RuntimeError, ValueError, pymupdf.FileDataError):
        return RedactionResult(status="failed")

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
