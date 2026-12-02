"""Persist completed local scans without storing raw matches."""

from datetime import datetime, timezone
from uuid import uuid4

from securewaste.db.repositories import (
    insert_document,
    insert_completed_scan,
    insert_finding,
)


def utc_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def persist_completed_scan(
    conn,
    upload,
    findings,
    started_at,
    ruleset_version,
):
    """Persist document, scan and findings atomically."""

    document_id = str(uuid4())
    scan_id = str(uuid4())
    finished_at = utc_now()

    finding_ids = [
        str(uuid4()) for finding in findings
    ]

    with conn:
        insert_document(
            conn,
            document_id,
            upload,
            started_at,
        )

        insert_completed_scan(
            conn,
            scan_id,
            document_id,
            ruleset_version,
            started_at,
            finished_at,
        )

        for finding, finding_id in zip(findings, finding_ids):
            insert_finding(
                conn,
                finding_id,
                scan_id,
                finding,
                finished_at,
            )

    for finding, finding_id in zip(findings, finding_ids):
        finding.id = finding_id

    return document_id, scan_id
