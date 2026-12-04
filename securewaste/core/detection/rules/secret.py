"""Secret and credential rule (FR-11). SCRUM-46.

High confidence for formats that are almost never anything else (AWS access key IDs, private-key
blocks, live provider tokens); lower confidence for "password = ..." style assignments, which are
often placeholders. Placeholders and environment-variable references are ignored.
Bounded quantifiers only (ReDoS, threat T-18).
"""

from __future__ import annotations

import re

from securewaste.core.detection.catalogue import Category
from securewaste.core.detection.models import Candidate
from securewaste.core.detection.rules.base import DetectionRule
from securewaste.core.extraction import PageText

# Publicly documented AWS examples (AWS docs), never real credentials.
KNOWN_EXAMPLES = frozenset({"AKIAIOSFODNN7EXAMPLE", "AKIAEXAMPLEKEY12345"})
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|dummy|fake|sample|changeme|your[_-]|<|\*{3}|x{6}|\$\{|%\(")
_ENV_REFERENCE = re.compile(r"(?i)^(?:os\.environ|os\.getenv|process\.env|env\(|getenv)")

# (pattern, confidence, value group). Group 0 = whole match is the secret.
_PATTERNS: tuple[tuple[re.Pattern[str], float, int], ...] = (
    (re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"), 0.95, 0),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), 0.95, 0),
    (re.compile(r"(?<![\w-])(?:sk|rk)_live_[A-Za-z0-9]{16,99}"), 0.95, 0),
    (re.compile(r"(?<![\w-])gh[pousr]_[A-Za-z0-9]{36,255}"), 0.95, 0),
    (re.compile(r"(?<![\w-])glpat-[A-Za-z0-9_-]{20,255}"), 0.95, 0),
    (re.compile(r"(?<![\w-])xox[abpr]-[A-Za-z0-9-]{10,200}"), 0.9, 0),
    (re.compile(r"(?<![\w-])eyJ[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{4,1000}\.[A-Za-z0-9_-]{4,500}"), 0.9, 0),  # JWT
    (re.compile(r"(?i)[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:([^\s@/]{6,128})@"), 0.9, 1),  # creds in URL
    # key = value, where the key name only has to CONTAIN a secret word: DB_PASSWORD, client-secret, NPM_TOKEN
    (
        re.compile(
            r"(?i)(?<![\w.-])[\w.-]{0,40}?(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.-]?key|apikey|"
            r"private[_.-]?key|(?<=[a-z])key|\bkey)[\w.-]{0,20}\s{0,3}[:=]\s{0,3}[\"']?([^\s\"']{8,128})"
        ),
        0.8,
        1,
    ),
)

# A secret word followed, on the same line, by a value that looks like a secret ("the password is X").
_NEAR_WORDS = re.compile(
    r"(?i)\b(?:password|passwd|pwd|passphrase|mot de passe|secret|token|api[ _-]?key|wi-?fi key)\b"
)
# Recovery material and PINs are short and only digits, so they need their own keyword right before them.
_CODE_WORDS = re.compile(
    r"(?i)\b(?:(?:recovery|backup|unseal|rescue)\s+(?:codes?|keys?(?:\s+share)?)|pin|alarm code)\b"
)
_CODE_VALUE = re.compile(r"\d{4,8}|\d{4}(?:-\d{4})+|[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4}){2,}")
_TOKEN = re.compile(r"[^\s]{1,200}")
_EDGES = "\"'.,;:()[]{}<>"


def _looks_secret(value: str) -> bool:
    """At least 8 characters mixing 3 of: lower, upper, digit, symbol. Words, dates and e-mails fail this."""
    if not 8 <= len(value) <= 128:
        return False
    classes = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    )
    return sum(classes) >= 3 and not ("@" in value and "." in value.split("@")[-1])


def _tokens_after(text: str, end: int, window: int):
    """(start, end, value) of whitespace-separated tokens on the same line within `window` chars."""
    line_end = text.find("\n", end)
    stop = min(len(text), end + window, line_end if line_end != -1 else len(text))
    for m in _TOKEN.finditer(text, end, stop):
        value = m.group(0).strip(_EDGES)
        offset = m.group(0).find(value)
        yield m.start() + offset, m.start() + offset + len(value), value


class SecretRule(DetectionRule):
    rule_id = "secret.pattern"
    category = Category.SECRET
    base_confidence = 0.8
    context_words = ("password", "token", "secret", "key", "credential")

    def find(self, page: PageText) -> list[Candidate]:
        found: dict[tuple[int, int], Candidate] = {}

        def add(start: int, end: int, value: str, confidence: float) -> None:
            if value in KNOWN_EXAMPLES or _PLACEHOLDER.search(value) or _ENV_REFERENCE.match(value):
                return
            if (start, end) not in found or found[(start, end)].confidence < confidence:
                found[(start, end)] = Candidate(
                    rule_id=self.rule_id,
                    category=self.category,
                    page_number=page.page_number,
                    char_start=start,
                    char_end=end,
                    raw_value=value,
                    confidence=confidence,
                )

        text = page.text
        for pattern, confidence, group in _PATTERNS:
            for m in pattern.finditer(text):
                value = m.group(group)
                if group == 1 and confidence == 0.8:
                    key = m.group(0)[: m.start(group) - m.start()].lower()
                    explicit_password = re.search(r"password|passwd|passphrase|pwd|pass\b|secret", key)
                    if not explicit_password and not _looks_secret(value) and len(value) < 16:
                        continue
                add(*m.span(group), value, confidence)
        for m in _NEAR_WORDS.finditer(text):
            if re.match(r"[ \t]{0,3}[:=]", text[m.end() :]):
                continue
            for start, end, value in _tokens_after(text, m.end(), 60):
                if _looks_secret(value):
                    add(start, end, value, 0.8)
                    break
        for m in _CODE_WORDS.finditer(text):
            for start, end, value in _tokens_after(text, m.end(), 40):
                if _CODE_VALUE.fullmatch(value):
                    add(start, end, value, 0.8)
        selected: list[Candidate] = []
        for candidate in sorted(
            found.values(),
            key=lambda c: (-(c.char_end - c.char_start), -c.confidence, c.char_start),
        ):
            if any(
                candidate.char_start < existing.char_end and candidate.char_end > existing.char_start
                for existing in selected
            ):
                continue
            selected.append(candidate)
        return sorted(selected, key=lambda c: c.char_start)
