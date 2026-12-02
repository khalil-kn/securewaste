"""Independently verify selected PDF findings."""

from securewaste.core.extraction import extract_pages
from securewaste.services.detect_service import detect_pages


def verify_selected_findings(
    output,
    selected_findings,
    limits,
    keywords,
    hmac_key,
):
    if not selected_findings:
        raise ValueError("No findings selected for verification")

    selected = {(finding.rule_id, finding.page_number, finding.value_hmac) for finding in selected_findings}

    pages = extract_pages(
        output,
        "pdf",
        limits,
        allow_empty_text=True,
    )

    remaining = detect_pages(
        pages,
        keywords,
        0.0,
        hmac_key,
    )

    return sorted(
        {
            (finding.page_number, finding.value_hmac)
            for finding in remaining
            if (
                finding.rule_id,
                finding.page_number,
                finding.value_hmac,
            )
            in selected
        }
    )
