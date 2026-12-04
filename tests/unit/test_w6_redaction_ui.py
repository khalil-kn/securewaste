"""W6 (SCRUM-25/26): explicit opt-in, irreversible-action confirmation, honest verification wording."""

import pytest
from flask import render_template
from test_redaction_routes import seed_document  # same folder: reuse the synthetic fixture helper


def test_selection_page_requires_confirmation_and_states_limits(client, db):
    document_id, _ = seed_document(db)
    html = client.get(f"/documents/{document_id}/redact").get_data(as_text=True)
    assert 'name="confirm_irreversible"' in html and "required" in html
    assert "permanently removed from the new copy" in html and "original PDF stays unchanged" in html
    assert "no OCR" in html
    # Nothing is pre-selected: redaction is an explicit opt-in per finding.
    assert 'name="finding_ids"' in html and "checked" not in html.split('name="finding_ids"', 1)[1].split(">", 1)[0]
    assert "alice@example.com" not in html


@pytest.mark.parametrize(
    ("status", "download", "verified_text"),
    [("verified", True, True), ("incomplete", False, False), ("failed", False, False)],
)
def test_only_a_verified_output_shows_download_and_verification(app, status, download, verified_text):
    redaction = {"id": "r1", "document_id": "d1", "status": status, "redacted_count": 1, "unmappable_count": 0}
    with app.test_request_context():
        html = render_template("redaction_result.html", redaction=redaction, items=[], csrf_token=lambda: "t")
    assert ("/redactions/r1/download" in html) is download
    assert ("Verification successful" in html) is verified_text
    assert ("no OCR" in html) is verified_text
    assert "The original document remains unchanged." in html
