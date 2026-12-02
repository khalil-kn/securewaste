from securewaste.core.redaction import RedactionTarget
from securewaste.services.redaction_service import targets_cover_findings


def test_complete_targets():
    class Finding:
        page_number = 1
        value_hmac = "test-fingerprint"

    targets = [
        RedactionTarget("test-fingerprint", 1, "alice@example.com")
    ]

    assert targets_cover_findings([Finding()], targets)


def test_missing_targets():
    class Finding:
        page_number = 1
        value_hmac = "test-fingerprint"

    assert not targets_cover_findings([Finding()], [])


def test_no_findings():
    assert not targets_cover_findings([], [])
