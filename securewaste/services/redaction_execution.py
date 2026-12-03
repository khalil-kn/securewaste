"""Execute and record a selective PDF redaction."""

import hashlib
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

from securewaste.core.extraction import extract_pages
from securewaste.core.security_policy import policy_ruleset_version
from securewaste.core.upload import Limits
from securewaste.db.repositories import (
    insert_redaction,
    insert_redaction_item,
)
from securewaste.services.pdf_redaction_workflow import (
    process_pdf_redaction_result,
)
from securewaste.services.policy_sync import refresh_policy
from securewaste.services.scan_persistence import utc_now


def execute_redaction(conn, config, document, scan, selected):

    if not selected:
        raise ValueError("No findings selected")

    if document["file_type"] != "pdf":
        raise ValueError("Not a PDF")

    if scan["document_id"] != document["id"]:
        raise ValueError("Invalid scan association")

    envelope = refresh_policy(config)

    expected_version = policy_ruleset_version(envelope, config["MIN_CONFIDENCE"])

    if scan["ruleset_version"] != expected_version:
        raise ValueError("Security policy changed; rescan required")

    if any(row["scan_id"] != scan["id"] for row in selected):
        raise ValueError("Invalid finding association")

    stored_name = document["stored_name"]

    expected = str(UUID(Path(stored_name).stem)) + ".pdf"

    if stored_name != expected:
        raise ValueError("Invalid stored filename")

    storage = Path(config["STORAGE_DIR"])
    source = storage / "originals" / stored_name

    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError("Original unavailable")

    if source.stat().st_size != document["size_bytes"]:
        raise ValueError("Original size mismatch")

    if hashlib.sha256(source.read_bytes()).hexdigest() != document["sha256"]:
        raise ValueError("Original integrity mismatch")

    limits = Limits(
        max_bytes=config["MAX_UPLOAD_MB"] * 1024 * 1024,
        max_pdf_pages=config["MAX_PDF_PAGES"],
        max_extracted_chars=config["MAX_EXTRACTED_CHARS"],
    )

    pages = extract_pages(source, "pdf", limits)

    findings = [
        SimpleNamespace(
            rule_id=row["rule_id"],
            page_number=row["page_number"],
            value_hmac=row["value_hmac"],
        )
        for row in selected
    ]

    redaction_id = str(uuid4())
    output_name = redaction_id + ".pdf"
    output = storage / "sanitized" / output_name

    result = process_pdf_redaction_result(
        source,
        output,
        pages,
        findings,
        envelope["policy"]["keywords"],
        config["MIN_CONFIDENCE"],
        config["HMAC_KEY"],
        limits,
    )

    outcomes = []

    for row in selected:
        fingerprint = (row["page_number"], row["value_hmac"])

        if fingerprint in result.still_present:
            outcome = "still_present"

        elif fingerprint in result.unmappable:
            outcome = "unmappable"

        elif result.status == "verified":
            outcome = "redacted"

        else:
            continue

        outcomes.append((row["id"], outcome))

    try:
        with conn:
            insert_redaction(
                conn,
                redaction_id,
                document["id"],
                scan["id"],
                output_name,
                result.status,
                sum(o == "redacted" for _, o in outcomes),
                sum(o == "unmappable" for _, o in outcomes),
                utc_now(),
            )

            for finding_id, outcome in outcomes:
                insert_redaction_item(
                    conn,
                    redaction_id,
                    finding_id,
                    outcome,
                )

    except Exception:
        if result.status == "verified":
            output.unlink(missing_ok=True)
        raise

    return redaction_id
