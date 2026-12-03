"""Validation of the scan metadata payload.

Pure functions: no database and no Flask, so the contract can be tested on its own.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

CLASSIFICATIONS = ("Public", "Internal", "Confidential", "Highly Confidential")
RISKS = ("Low", "Medium", "High")
COUNT_KEYS = ("email", "phone", "keyword")
MAX_COUNT = 1_000_000

# Pagination bounds of the history endpoint.
DEFAULT_LIMIT = 50
MAX_LIMIT = 200

# risk is OPTIONAL in the interim S3 contract (overall risk deferred to Sprint 4).
# employee_id is NEVER accepted from the client; it is populated server-side from
# verified authentication (SCRUM-45). Sending it is a forbidden field.
ALLOWED_KEYS = frozenset({"event_id", "timestamp", "classification", "risk", "counts"})


class PayloadError(ValueError):
    """Raised when the request body does not match the metadata contract."""

    def __init__(self, details: list[str]) -> None:
        super().__init__("; ".join(details))
        self.details = details


@dataclass(frozen=True)
class ScanEvent:
    """One validated scan event, ready to be stored."""

    event_id: str
    event_timestamp: datetime
    classification: str
    risk: str | None
    counts: dict[str, int]


@dataclass(frozen=True)
class QueryParams:
    """Validated query parameters of the history and statistics endpoints.

    `from` is inclusive and `to` is exclusive, so consecutive windows never overlap.
    `employee_id` is only a requested scope: whether the caller may read it is decided by the
    authorization layer, never by the parameter itself.
    """

    limit: int = DEFAULT_LIMIT
    offset: int = 0
    date_from: datetime | None = None
    date_to: datetime | None = None
    employee_id: str | None = None

    @property
    def has_date_filter(self) -> bool:
        return self.date_from is not None or self.date_to is not None


class QueryError(ValueError):
    """Raised when a query parameter does not match the contract."""

    def __init__(self, details: list[str]) -> None:
        super().__init__("; ".join(details))
        self.details = details


def parse_query_params(args: Any) -> QueryParams:
    """Validate the query string of the history and statistics endpoints.

    Only pagination, date window and an optional employee scope are accepted. Anything else is
    refused, so no filter can smuggle content in or widen the caller's scope.
    """
    errors: list[str] = []

    limit = _int_param(args, "limit", DEFAULT_LIMIT, errors, minimum=1, maximum=MAX_LIMIT)
    offset = _int_param(args, "offset", 0, errors, minimum=0)

    date_from = _timestamp_param(args, "from", errors)
    date_to = _timestamp_param(args, "to", errors)

    employee_id: str | None = None
    raw_employee = args.get("employee_id")
    if raw_employee is not None and raw_employee != "":
        try:
            employee_id = str(uuid.UUID(str(raw_employee)))
        except (ValueError, AttributeError, TypeError):
            errors.append("employee_id must be a UUID")
    elif raw_employee == "":
        errors.append("employee_id must be a UUID")

    if date_from is not None and date_to is not None and date_from >= date_to:
        errors.append("from must be strictly earlier than to")

    if errors:
        raise QueryError(errors)

    return QueryParams(
        limit=limit or DEFAULT_LIMIT,
        offset=offset or 0,
        date_from=date_from,
        date_to=date_to,
        employee_id=employee_id,
    )


def _int_param(
    args: Any,
    name: str,
    default: int,
    errors: list[str],
    *,
    minimum: int,
    maximum: int | None = None,
) -> int | None:
    raw = args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(str(raw))
    except (TypeError, ValueError):
        errors.append(f"{name} must be an integer")
        return None
    if value < minimum:
        errors.append(f"{name} must be greater than or equal to {minimum}")
        return None
    if maximum is not None and value > maximum:
        errors.append(f"{name} must be less than or equal to {maximum}")
        return None
    return value


def _timestamp_param(args: Any, name: str, errors: list[str]) -> datetime | None:
    raw = args.get(name)
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        errors.append(f"{name} must be an ISO 8601 date and time")
        return None
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        errors.append(f"{name} must be an ISO 8601 date and time")
        return None
    if moment.tzinfo is None:
        errors.append(f"{name} must include a timezone offset")
        return None
    return moment


def parse_scan_payload(payload: Any) -> ScanEvent:
    """Turn a decoded JSON body into a `ScanEvent`, or raise `PayloadError`.

    Only metadata is accepted. Any other key is refused, so document text, file names, paths and
    matched values cannot be stored even by accident.
    """
    if not isinstance(payload, dict):
        raise PayloadError(["the request body must be a JSON object"])

    errors: list[str] = []
    unknown = sorted(set(payload) - ALLOWED_KEYS)
    if unknown:
        errors.append(
            f"unknown key: {', '.join(unknown)}; only the keys event_id, timestamp, classification, "
            "risk and counts are accepted, document text, file names, paths and matched values are not"
        )
    # risk is optional in the interim S3 contract; everything else is required.
    required_keys = ALLOWED_KEYS - {"risk"}
    missing = sorted(required_keys - set(payload))
    if missing:
        errors.append(f"missing required keys: {', '.join(missing)}")

    event_id = _event_id(payload, errors)
    event_timestamp = _timestamp(payload, errors)
    classification = _choice(payload, "classification", CLASSIFICATIONS, errors)
    risk = _optional_choice(payload, "risk", RISKS, errors)
    counts = _counts(payload, errors)

    if errors:
        raise PayloadError(errors)

    return ScanEvent(
        event_id=event_id or "",
        event_timestamp=event_timestamp or datetime.fromtimestamp(0),
        classification=classification or "",
        risk=risk,
        counts=counts,
    )


def _event_id(payload: dict[str, Any], errors: list[str]) -> str | None:
    if "event_id" not in payload:
        return None
    raw = payload["event_id"]
    if not isinstance(raw, str):
        errors.append("event_id must be a UUID string")
        return None
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        errors.append("event_id must be a UUID")
        return None


def _timestamp(payload: dict[str, Any], errors: list[str]) -> datetime | None:
    if "timestamp" not in payload:
        return None
    raw = payload["timestamp"]
    if not isinstance(raw, str):
        errors.append("timestamp must be an ISO 8601 date and time")
        return None
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        errors.append("timestamp must be an ISO 8601 date and time")
        return None
    if moment.tzinfo is None:
        errors.append("timestamp must include a timezone offset")
        return None
    return moment


def _choice(payload: dict[str, Any], key: str, allowed: tuple[str, ...], errors: list[str]) -> str | None:
    if key not in payload:
        return None
    value = payload[key]
    if not isinstance(value, str) or value not in allowed:
        errors.append(f"{key} must be one of {', '.join(allowed)}")
        return None
    return value


def _optional_choice(payload: dict[str, Any], key: str, allowed: tuple[str, ...], errors: list[str]) -> str | None:
    if key not in payload or payload[key] is None:
        return None
    value = payload[key]
    if not isinstance(value, str) or value not in allowed:
        errors.append(f"{key} must be one of {', '.join(allowed)} or null")
        return None
    return value


def _counts(payload: dict[str, Any], errors: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    if "counts" not in payload:
        return counts
    raw = payload["counts"]
    if not isinstance(raw, dict):
        errors.append("counts must be an object with the keys email, phone and keyword")
        return counts
    unknown = sorted(set(raw) - set(COUNT_KEYS))
    if unknown:
        errors.append(f"counts accepts only the keys {', '.join(COUNT_KEYS)}")
    missing = sorted(set(COUNT_KEYS) - set(raw))
    if missing:
        errors.append(f"counts is missing the keys: {', '.join(missing)}")
    for key in COUNT_KEYS:
        if key not in raw:
            continue
        value = raw[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNT:
            errors.append(f"counts.{key} must be an integer between 0 and {MAX_COUNT}")
            continue
        counts[key] = value
    return counts
