"""Detection service for /detect (Issue #5).

Consumes the page text produced by extract_pages() — the PDF→text step owned by Milestone 1
issue #4 — and runs the detection engine over those pages. This module does not read files
itself and persists nothing (persistence is Milestone 3).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from securewaste.core.detection.engine import DetectionEngine
from securewaste.core.detection.rules.email import EmailRule
from securewaste.core.detection.rules.financial import IbanRule, PaymentCardRule
from securewaste.core.detection.rules.keywords import KeywordRule
from securewaste.core.detection.rules.label import ConfidentialityLabelRule
from securewaste.core.detection.rules.phone import PhoneRule
from securewaste.core.detection.rules.salary import SalaryRule
from securewaste.core.detection.rules.secret import SecretRule
from securewaste.core.extraction import PageText, extract_pages
from securewaste.core.upload import Limits


def _build_rules(keywords: list[str], categories=None):
    available = [
        ("email", EmailRule()),
        ("phone", PhoneRule()),
        ("payment_card", PaymentCardRule()),
        ("iban", IbanRule()),
        ("secret", SecretRule()),
        ("keyword", SalaryRule()),
        ("confidentiality_label", ConfidentialityLabelRule()),
    ]

    if keywords:
        available.append(("keyword", KeywordRule(keywords)))

    return [rule for category, rule in available if categories is None or category in categories]


def detect_pages(
    pages: list[PageText],
    keywords: list[str],
    min_confidence: float,
    hmac_key: bytes,
    *,
    policy: dict | None = None,
) -> list:
    """Run detection over already-extracted pages; findings never contain raw values (ST-01)."""
    if policy is not None:
        keywords = policy["keywords"]

    # Always run all available masking rules.
    rules = _build_rules(keywords)
    engine = DetectionEngine(rules, min_confidence, hmac_key)
    findings = engine.scan(pages)

    if policy is not None:
        allowed = set(policy["categories"])

        findings = [finding for finding in findings if finding.category.value in allowed]

        for finding in findings:
            finding.recommendation = policy["recommendations"][finding.category.value]

    return findings


def scan_file(
    path: Path,
    file_type: Literal["pdf", "txt"],
    limits: Limits,
    keywords: list[str],
    min_confidence: float,
    hmac_key: bytes,
    *,
    policy: dict | None = None,
) -> tuple[list, list[PageText]]:
    """Extract text (reusing issue #4's extract_pages) then detect. Returns (findings, pages)."""
    pages = extract_pages(path, file_type, limits)
    return detect_pages(pages, keywords, min_confidence, hmac_key, policy=policy), pages
