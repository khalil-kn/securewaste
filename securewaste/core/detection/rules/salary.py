"""Contextual salary amount detection."""

from __future__ import annotations

import re

from securewaste.core.detection.catalogue import Category
from securewaste.core.detection.models import Candidate
from securewaste.core.detection.rules.base import DetectionRule
from securewaste.core.extraction import PageText

_AMOUNT = (
    r"(?:[0-9]{1,3}(?:[ ,.\u00a0\u202f][0-9]{3}){1,4}"
    r"|[0-9]{1,9})(?:[.,][0-9]{1,2})?"
)

_CURRENCY = r"(?:TND|DT|EUR|USD|GBP|CHF|€|\$|£)"

_PATTERN = re.compile(
    r"\b(?:salary|salaries|salaire|salaires|compensation|"
    r"remuneration|rémunération)\b"
    r"[ \t]{0,12}[:=]?[ \t]{0,12}"
    rf"(?P<amount>{_CURRENCY}[ \t]{{0,3}}{_AMOUNT}"
    rf"|{_AMOUNT}[ \t]{{0,3}}{_CURRENCY})"
    r"(?![\w.,])",
    re.IGNORECASE,
)


class SalaryRule(DetectionRule):
    rule_id = "keyword.salary_amount"
    category = Category.KEYWORD
    base_confidence = 0.95

    def find(self, page: PageText) -> list[Candidate]:
        return [
            Candidate(
                rule_id=self.rule_id,
                category=self.category,
                page_number=page.page_number,
                char_start=match.start("amount"),
                char_end=match.end("amount"),
                raw_value=match.group("amount"),
                confidence=self.base_confidence,
            )
            for match in _PATTERN.finditer(page.text)
        ]
