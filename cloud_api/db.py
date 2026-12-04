"""PostgreSQL access for the cloud metadata API.

Only metadata is stored here: counts, classification and risk. Document text, filenames, paths
and matched values never reach this module (ADR-0006: a raw value never leaves detection).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

# The migration script of this service. It is applied by the operator (CI and the local setup in
# cloud_api/README.md), so the DDL lives in exactly one place.
SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class DuplicateEventError(Exception):
    """Raised when an event_id has already been stored."""


def connect(database_url: str) -> psycopg.Connection[dict[str, Any]]:
    """Open a connection that returns rows as dicts."""
    connection = psycopg.Connection[dict[str, Any]].connect(database_url, row_factory=dict_row, connect_timeout=5)
    # Timestamps are returned in UTC whatever the server time zone is (SCRUM-40, D3). A SET, not the `options`
    # connection parameter, so a caller's own options (e.g. search_path) are kept.
    connection.execute("SET TIME ZONE 'UTC'")
    connection.commit()
    return connection


@contextmanager
def open_connection(database_url: str) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """Open a connection and close it when the block ends."""
    connection = connect(database_url)
    try:
        yield connection
    finally:
        connection.close()


def insert_scan_event(
    connection: psycopg.Connection[dict[str, Any]],
    *,
    event_id: str,
    event_timestamp: datetime,
    classification: str,
    risk: str | None,
    email_count: int,
    phone_count: int,
    keyword_count: int,
    employee_id: str | None = None,
    commit: bool = True,
) -> dict[str, Any]:
    """Store one scan event and return the stored row."""
    # Never let a malformed identity reach PostgreSQL (would surface as a 500).
    if employee_id is not None:
        try:
            employee_id = str(uuid.UUID(str(employee_id)))
        except (ValueError, AttributeError, TypeError):
            employee_id = None
    try:
        row = connection.execute(
            """
            INSERT INTO scan_events (
                event_id, event_timestamp, classification, risk, employee_id,
                email_count, phone_count, keyword_count
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING event_id, event_timestamp, classification, risk, employee_id,
                      email_count, phone_count, keyword_count, received_at
            """,
            (
                event_id,
                event_timestamp,
                classification,
                risk,
                employee_id,
                email_count,
                phone_count,
                keyword_count,
            ),
        ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        connection.rollback()
        raise DuplicateEventError(f"event_id already stored: {event_id}") from exc
    if row is None:
        raise RuntimeError("the database returned no row for the inserted event")
    if commit:
        connection.commit()
    return row


def get_scan_event(connection: psycopg.Connection[dict[str, Any]], event_id: str) -> dict[str, Any] | None:
    """Return one stored event, or None when the event_id is unknown."""
    row = connection.execute(
        """
        SELECT event_id, event_timestamp, classification, risk, employee_id,
               email_count, phone_count, keyword_count, received_at
        FROM scan_events
        WHERE event_id = %s
        """,
        (event_id,),
    ).fetchone()
    return row


# --------------------------------------------------------------------------- #
# History and statistics reads
#
# The scope is always a server-side decision: `employee_ids=None` means every record the
# caller is allowed to see, a list restricts the query to those owners. Rows whose owner is
# unknown (legacy rows with NULL employee_id) are only visible to callers that may read all
# records, so an unscoped privileged read is complete while a scoped read never leaks them.
# --------------------------------------------------------------------------- #
_EVENT_COLUMNS = """
    SELECT event_id, event_timestamp, classification, risk, employee_id,
           email_count, phone_count, keyword_count, received_at
    FROM scan_events
"""


def _scope_clause(
    employee_ids: Sequence[str] | None,
) -> tuple[str, list[Any]]:
    """Build the owner filter and its parameters.

    Only the number of placeholders is interpolated; every value is passed as a query
    parameter, so no caller-supplied text ever reaches the SQL string.
    """
    if employee_ids is None:
        return "", []
    owners = list(employee_ids)
    if not owners:
        # An empty scope must match no row rather than every row.
        return " AND FALSE", []
    placeholders = ", ".join(["%s"] * len(owners))
    return f" AND employee_id IN ({placeholders})", list(owners)


def _date_clause(
    date_from: datetime | None,
    date_to: datetime | None,
) -> tuple[str, list[Any]]:
    """Build the date filter. `from` is inclusive, `to` is exclusive."""
    clause = ""
    params: list[Any] = []
    if date_from is not None:
        clause += " AND event_timestamp >= %s"
        params.append(date_from)
    if date_to is not None:
        clause += " AND event_timestamp < %s"
        params.append(date_to)
    return clause, params


def list_scan_events(
    connection: psycopg.Connection[dict[str, Any]],
    *,
    employee_ids: Sequence[str] | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return one page of scan events, newest first.

    The order is `(event_timestamp DESC, event_id DESC)` so paging is stable even when several
    events share a timestamp.
    """
    scope, scope_params = _scope_clause(employee_ids)
    dates, date_params = _date_clause(date_from, date_to)
    params = [*scope_params, *date_params, limit, offset]
    rows = connection.execute(
        f"""
        {_EVENT_COLUMNS}
        WHERE TRUE{scope}{dates}
        ORDER BY event_timestamp DESC, event_id DESC
        LIMIT %s OFFSET %s
        """,
        params,
    ).fetchall()
    return list(rows)


def count_scan_events(
    connection: psycopg.Connection[dict[str, Any]],
    *,
    employee_ids: Sequence[str] | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
) -> int:
    """Return how many scan events match the scope and the date window."""
    scope, scope_params = _scope_clause(employee_ids)
    dates, date_params = _date_clause(date_from, date_to)
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS total
        FROM scan_events
        WHERE TRUE{scope}{dates}
        """,  # noqa: S608 - only server-generated placeholders are interpolated
        [*scope_params, *date_params],
    ).fetchone()
    return int(row["total"]) if row else 0


def aggregate_scan_events(
    connection: psycopg.Connection[dict[str, Any]],
    *,
    employee_ids: Sequence[str] | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate the authorized scan records.

    Returns the total number of scans, the summed counts per finding type and the number of
    scans per classification and per risk. Records without a risk are counted as `unrated`;
    a risk is never invented for them.
    """
    scope, scope_params = _scope_clause(employee_ids)
    dates, date_params = _date_clause(date_from, date_to)
    params = [*scope_params, *date_params]

    totals = connection.execute(
        f"""
        SELECT COUNT(*) AS scans,
               COALESCE(SUM(email_count), 0) AS email,
               COALESCE(SUM(phone_count), 0) AS phone,
               COALESCE(SUM(keyword_count), 0) AS keyword
        FROM scan_events
        WHERE TRUE{scope}{dates}
        """,  # noqa: S608 - only server-generated placeholders are interpolated
        params,
    ).fetchone()

    by_classification = connection.execute(
        f"""
        SELECT classification, COUNT(*) AS scans
        FROM scan_events
        WHERE TRUE{scope}{dates}
        GROUP BY classification
        ORDER BY classification ASC
        """,  # noqa: S608 - only server-generated placeholders are interpolated
        params,
    ).fetchall()

    by_risk = connection.execute(
        f"""
        SELECT COALESCE(risk, 'unrated') AS risk, COUNT(*) AS scans
        FROM scan_events
        WHERE TRUE{scope}{dates}
        GROUP BY COALESCE(risk, 'unrated')
        ORDER BY risk ASC
        """,  # noqa: S608 - only server-generated placeholders are interpolated
        params,
    ).fetchall()

    return {
        "totals": {
            "scans": int(totals["scans"]) if totals else 0,
            "email": int(totals["email"]) if totals else 0,
            "phone": int(totals["phone"]) if totals else 0,
            "keyword": int(totals["keyword"]) if totals else 0,
        },
        "by_classification": {row["classification"]: int(row["scans"]) for row in by_classification},
        "by_risk": {row["risk"]: int(row["scans"]) for row in by_risk},
    }
