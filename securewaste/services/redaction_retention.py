"""Coordinate original PDF storage and scan persistence."""

from securewaste.core.detection.catalogue import RULESET_VERSION
from securewaste.services.original_storage import preserve_original
from securewaste.services.scan_persistence import persist_completed_scan


def retain_pdf_for_redaction(
    conn,
    source,
    storage_dir,
    upload,
    findings,
    started_at,
    *,
    ruleset_version=RULESET_VERSION,
):
    """Preserve an original PDF and persist its masked findings."""

    if upload.file_type != "pdf":
        raise ValueError("Redaction requires a PDF")

    if not findings:
        raise ValueError("No findings available for redaction")

    original = preserve_original(
        source,
        storage_dir,
        upload,
    )

    try:
        document_id, scan_id = persist_completed_scan(
            conn,
            upload,
            findings,
            started_at,
            ruleset_version,
        )

    except BaseException:
        original.unlink(missing_ok=True)
        raise

    return document_id, scan_id
