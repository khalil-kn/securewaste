"""Build PDF redaction targets without exposing raw values to the UI."""

from __future__ import annotations

from securewaste.core.detection.masking import value_hmac
from securewaste.core.extraction import PageText
from securewaste.core.redaction import RedactionTarget
from securewaste.services.detect_service import _build_rules


def build_redaction_targets(
    pages: list[PageText],
    keywords: list[str],
    min_confidence: float,
    hmac_key: bytes,
    findings: list,
) -> list[RedactionTarget]:
    """Re-detect raw matches locally and match them to approved findings."""

    approved = {
        (finding.rule_id, finding.page_number, finding.value_hmac)
        for finding in findings
    }

    targets: list[RedactionTarget] = []
    seen: set[tuple] = set()

    for page in pages:
        for rule in _build_rules(keywords):
            for candidate in rule.find(page):
                if candidate.confidence < min_confidence:
                    continue

                fingerprint = value_hmac(
                    hmac_key,
                    candidate.rule_id,
                    candidate.raw_value,
                )

                key = (
                    candidate.rule_id,
                    candidate.page_number,
                    fingerprint,
                )

                if key not in approved or key in seen:
                    continue

                seen.add(key)

                targets.append(
                    RedactionTarget(
                        finding_id=fingerprint,
                        page_number=candidate.page_number,
                        value=candidate.raw_value,
                    )
                )

    return targets


def targets_cover_findings(findings: list, targets: list[RedactionTarget]) -> bool:
    """Fail closed if any finding lacks a corresponding redaction target."""
    if not findings or not targets:
        return False

    expected = {
        (finding.page_number, finding.value_hmac)
        for finding in findings
    }

    actual = {
        (target.page_number, target.finding_id)
        for target in targets
    }

    return expected == actual
