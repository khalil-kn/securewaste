from __future__ import annotations

import logging
from uuid import UUID, uuid4

from flask import Flask, current_app, g, request
from psycopg import Error
from werkzeug.exceptions import ServiceUnavailable

from cloud_api.audit_repository import (
    AuditAction,
    AuditOutcome,
    insert_audit_event,
)
from cloud_api.db import open_connection

log = logging.getLogger(__name__)


def init_audit(app: Flask) -> None:
    """Register server-generated request correlation IDs."""

    @app.before_request
    def assign_correlation_id():
        g.correlation_id = uuid4()

    @app.after_request
    def attach_correlation_id(response):
        response = audit_operation_response(response)

        correlation = g.get("correlation_id")

        if correlation is not None:
            response.headers["X-Correlation-ID"] = str(correlation)

        return response


def current_correlation_id() -> UUID:
    correlation = g.get("correlation_id")

    if correlation is None:
        correlation = uuid4()
        g.correlation_id = correlation

    return correlation


def record_audit(
    action: AuditAction,
    outcome: AuditOutcome,
    *,
    actor_id: str | UUID | None = None,
    connection=None,
    required: bool = True,
) -> bool:
    """Record approved metadata, optionally inside an existing transaction."""

    correlation = current_correlation_id()

    try:
        if connection is not None:
            insert_audit_event(
                connection,
                actor_id=actor_id,
                action=action,
                outcome=outcome,
                correlation_id=correlation,
            )
        else:
            with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as audit_connection:
                insert_audit_event(
                    audit_connection,
                    actor_id=actor_id,
                    action=action,
                    outcome=outcome,
                    correlation_id=correlation,
                )
                audit_connection.commit()

        return True

    except Error:
        log.error(
            "audit persistence unavailable: action=%s outcome=%s correlation=%s",
            action.value,
            outcome.value,
            correlation,
        )

        if connection is not None or required:
            raise ServiceUnavailable("audit_unavailable") from None

        return False


_OPERATION_ACTIONS = {
    "cloud_api.store_scan": AuditAction.SCAN_SYNC,
    "cloud_api.get_scan": AuditAction.SCAN_READ,
    "cloud_api.list_scans": AuditAction.SCAN_HISTORY_READ,
    "cloud_api.scan_statistics": AuditAction.SCAN_STATS_READ,
    "credential_management.provision_employee": AuditAction.EMPLOYEE_CREATE,
    "credential_management.read_employee": AuditAction.EMPLOYEE_READ,
    "credential_management.update_employee_role": AuditAction.EMPLOYEE_ROLE_CHANGE,
    "credential_management.deactivate": AuditAction.EMPLOYEE_DEACTIVATE,
    "credential_management.provision_credential": AuditAction.CREDENTIAL_ISSUE,
    "credential_management.read_credentials": AuditAction.CREDENTIAL_LIST,
    "credential_management.rotate": AuditAction.CREDENTIAL_ROTATE,
    "credential_management.revoke": AuditAction.CREDENTIAL_REVOKE,
    "security_audit.list_events": AuditAction.AUDIT_READ,
    "security_policy.read_policy": AuditAction.POLICY_READ,
    "security_policy.update_policy": AuditAction.POLICY_UPDATE,
}


def current_operation() -> AuditAction | None:
    if request.method == "OPTIONS":
        return None
    return _OPERATION_ACTIONS.get(request.endpoint)


def record_operation_success(connection) -> None:
    """Record an operation inside its business transaction."""

    action = current_operation()
    principal = g.get("principal")

    if action is None or principal is None:
        raise RuntimeError("missing audit operation context")

    record_audit(
        action,
        AuditOutcome.SUCCESS,
        actor_id=principal.employee_id,
        connection=connection,
    )


def audit_operation_response(response):
    """Record operation outcomes not already committed transactionally."""

    action = current_operation()

    if action is None or g.get("operation_audited", False):
        return response

    principal = g.get("principal")
    actor_id = principal.employee_id if principal is not None else None

    if response.status_code in (401, 403):
        outcome = AuditOutcome.DENIED
    elif 200 <= response.status_code < 300:
        outcome = AuditOutcome.SUCCESS
    else:
        outcome = AuditOutcome.FAILURE

    recorded = record_audit(
        action,
        outcome,
        actor_id=actor_id,
        required=False,
    )

    if not recorded and outcome == AuditOutcome.SUCCESS:
        response = current_app.make_response(({"error": "audit_unavailable"}, 503))
        response.headers["Cache-Control"] = "no-store"

    return response
