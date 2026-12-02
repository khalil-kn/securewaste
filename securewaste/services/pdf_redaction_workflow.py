"""Request-local PDF redaction workflow."""

from pathlib import Path
from tempfile import TemporaryDirectory

from securewaste.core.errors import ExtractionFailed
from securewaste.core.redaction import redact, RedactionResult
from securewaste.core.upload import Limits
from securewaste.services.redaction_service import (
    build_redaction_targets,
    targets_cover_findings,
)
from securewaste.services.redaction_verification import (
    verify_selected_findings,
)


def process_pdf_redaction_result(
    source: Path,
    output: Path,
    pages: list,
    findings: list,
    keywords: list[str],
    min_confidence: float,
    hmac_key: bytes,
    limits: Limits,
) -> RedactionResult:
    """Export only after both verification stages succeed."""

    source, output = Path(source), Path(output)

    if not findings or output.exists():
        return RedactionResult(status="failed")

    if source.resolve() == output.resolve():
        return RedactionResult(status="failed")

    targets = build_redaction_targets(
        pages,
        keywords,
        min_confidence,
        hmac_key,
        findings,
    )

    if not targets_cover_findings(findings, targets):
        mapped = {
            (target.page_number, target.finding_id)
            for target in targets
        }

        return RedactionResult(
            status="incomplete",
            unmappable=[
                (finding.page_number, finding.value_hmac)
                for finding in findings
                if (finding.page_number, finding.value_hmac)
                not in mapped
            ],
        )

    try:
        with TemporaryDirectory(
            prefix=".verify-",
            dir=output.parent,
        ) as directory:

            staged = Path(directory) / "candidate.pdf"

            result = redact(source, staged, targets)

            if result.status != "verified":
                return result

            remaining = verify_selected_findings(
                staged,
                findings,
                limits,
                keywords,
                hmac_key,
            )

            if remaining:
                result.status = "incomplete"
                result.still_present = remaining
                return result

            created = False

            try:
                with output.open("xb") as destination:
                    created = True

                    with staged.open("rb") as verified:
                        while True:
                            chunk = verified.read(1024 * 1024)
                            if not chunk:
                                break
                            destination.write(chunk)

            except BaseException:
                if created:
                    output.unlink(missing_ok=True)
                raise

            return result

    except (ExtractionFailed, OSError, RuntimeError, ValueError):
        return RedactionResult(status="failed")


def process_pdf_redaction(
    source: Path,
    output: Path,
    pages: list,
    findings: list,
    keywords: list[str],
    min_confidence: float,
    hmac_key: bytes,
    limits: Limits | None = None,
) -> bool:
    """Compatibility wrapper for existing callers."""

    if limits is None:
        limits = Limits(
            max_bytes=10 * 1024 * 1024,
            max_pdf_pages=100,
            max_extracted_chars=1000000,
        )

    result = process_pdf_redaction_result(
        source,
        output,
        pages,
        findings,
        keywords,
        min_confidence,
        hmac_key,
        limits,
    )

    return result.status == "verified"
