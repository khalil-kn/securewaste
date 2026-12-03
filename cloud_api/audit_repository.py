from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4


class AuditAction(StrEnum):
    AUTHENTICATION = "authentication"
    SCAN_SYNC = "scan.sync"
    SCAN_READ = "scan.read"
    SCAN_HISTORY_READ = "scan.history.read"
    SCAN_STATS_READ = "scan.stats.read"
    EMPLOYEE_CREATE = "employee.create"
    EMPLOYEE_READ = "employee.read"
    EMPLOYEE_ROLE_CHANGE = "employee.role.change"
    EMPLOYEE_DEACTIVATE = "employee.deactivate"
    CREDENTIAL_ISSUE = "credential.issue"
    CREDENTIAL_LIST = "credential.list"
    CREDENTIAL_ROTATE = "credential.rotate"
    CREDENTIAL_REVOKE = "credential.revoke"
    AUDIT_READ = "audit.read"
    POLICY_READ = "policy.read"
    POLICY_UPDATE = "policy.update"
    ADMIN_BOOTSTRAP = "admin.bootstrap"
    CREDENTIAL_MIGRATE = "credential.migrate"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100
MAX_OFFSET = 10000


def _validate_uuid(value: str | UUID) -> UUID:
    try:
        return UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("invalid audit identifier") from None


def insert_audit_event(
    connection,
    *,
    actor_id: str | UUID | None,
    action: AuditAction,
    outcome: AuditOutcome,
    correlation_id: str | UUID,
) -> dict[str, Any]:
    """Insert approved metadata without committing the transaction."""

    if not isinstance(action, AuditAction):
        raise ValueError("invalid audit action")

    if not isinstance(outcome, AuditOutcome):
        raise ValueError("invalid audit outcome")

    actor = _validate_uuid(actor_id) if actor_id is not None else None
    correlation = _validate_uuid(correlation_id)

    row = connection.execute(
        """
        INSERT INTO security_audit_events (
            audit_id,
            actor_id,
            action,
            outcome,
            correlation_id
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING audit_id, occurred_at, actor_id,
                  action, outcome, correlation_id
        """,
        (
            uuid4(),
            actor,
            action.value,
            outcome.value,
            correlation,
        ),
    ).fetchone()

    if row is None:
        raise RuntimeError("audit insertion failed")

    return row


def list_audit_events(
    connection,
    *,
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return a bounded page of approved audit metadata."""

    if type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE:
        raise ValueError("invalid audit page size")

    if type(offset) is not int or not 0 <= offset <= MAX_OFFSET:
        raise ValueError("invalid audit offset")

    rows = connection.execute(
        """
        SELECT audit_id, occurred_at, actor_id,
               action, outcome, correlation_id
        FROM security_audit_events
        ORDER BY occurred_at DESC, audit_id DESC
        LIMIT %s OFFSET %s
        """,
        (limit, offset),
    ).fetchall()

    return list(rows)


def count_audit_events(connection) -> int:
    """Count stored audit records."""

    row = connection.execute("SELECT COUNT(*) AS total FROM security_audit_events").fetchone()

    return int(row["total"]) if row else 0


def list_audit_events_before(
    connection,
    *,
    before_id: str | UUID,
    limit: int = DEFAULT_PAGE_SIZE,
) -> list[dict[str, Any]]:
    """Retrieve older events without shifting offsets."""

    if type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE:
        raise ValueError("invalid audit page size")

    cursor = _validate_uuid(before_id)

    anchor = connection.execute(
        """
        SELECT occurred_at, audit_id
        FROM security_audit_events
        WHERE audit_id = %s
        """,
        (cursor,),
    ).fetchone()

    if anchor is None:
        raise ValueError("invalid audit cursor")

    rows = connection.execute(
        """
        SELECT audit_id, occurred_at, actor_id,
               action, outcome, correlation_id
        FROM security_audit_events
        WHERE (occurred_at, audit_id) < (%s, %s)
        ORDER BY occurred_at DESC, audit_id DESC
        LIMIT %s
        """,
        (
            anchor["occurred_at"],
            anchor["audit_id"],
            limit,
        ),
    ).fetchall()

    return list(rows)
