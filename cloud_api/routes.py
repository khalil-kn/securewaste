"""HTTP endpoints of the cloud metadata API."""

from __future__ import annotations

import uuid
from importlib import import_module

from flask import Blueprint, current_app, g, jsonify, request
from werkzeug.exceptions import BadRequest

from cloud_api.audit import record_operation_success
from cloud_api.auth import (
    AuthorizationError,
    Permission,
    authorize_employee_access,
    require_permission,
    resolve_owner_id,
    resolve_read_scope,
)
from cloud_api.db import (
    DuplicateEventError,
    aggregate_scan_events,
    count_scan_events,
    get_scan_event,
    insert_scan_event,
    list_scan_events,
    open_connection,
)
from cloud_api.validation import PayloadError, QueryError, parse_query_params, parse_scan_payload

psycopg = import_module("psycopg")

bp = Blueprint("cloud_api", __name__)


@bp.get("/health")
def health():
    """Public liveness check."""
    return jsonify({"status": "ok", "service": "securewaste-cloud"})


@bp.post("/api/v1/scans")
@require_permission(Permission.SCAN_CREATE)
def store_scan():
    """Store the metadata of one scan event, owned by the authenticated employee."""
    if not request.is_json:
        return _error("unsupported_media_type", "the Content-Type must be application/json"), 415

    try:
        payload = request.get_json()
    except BadRequest:
        return _error("invalid_json", "the request body is not valid JSON"), 400
    if payload is None:
        return _error("invalid_json", "the request body is not valid JSON"), 400

    # Ownership comes only from the validated token. A client-supplied employee_id is a
    # forbidden field: parse_scan_payload below rejects it with 400.
    owner_id = resolve_owner_id()

    try:
        event = parse_scan_payload(payload)
    except PayloadError as exc:
        return (
            jsonify(
                {
                    "error": "invalid_request",
                    "message": "the scan metadata does not match the contract",
                    "details": exc.details,
                }
            ),
            400,
        )

    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            insert_scan_event(
                connection,
                event_id=event.event_id,
                event_timestamp=event.event_timestamp,
                classification=event.classification,
                risk=event.risk,
                email_count=event.counts["email"],
                phone_count=event.counts["phone"],
                keyword_count=event.counts["keyword"],
                employee_id=owner_id,
                commit=False,
            )
            record_operation_success(connection)
            connection.commit()
            g.operation_audited = True
    except DuplicateEventError:
        try:
            with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
                existing = get_scan_event(connection, event.event_id)
        except psycopg.OperationalError:
            return _error("database_unavailable", "the database is not reachable"), 503

        if existing is None or str(existing.get("employee_id")) != owner_id:
            return _error("not_found", "the scan event was not found"), 404

        return _error("duplicate_event", "this event_id has already been stored"), 409
    except psycopg.OperationalError:
        return _error("database_unavailable", "the database is not reachable"), 503

    return jsonify({"event_id": event.event_id, "status": "stored"}), 201


@bp.get("/api/v1/scans/<event_id>")
@require_permission(Permission.SCAN_READ_OWN)
def get_scan(event_id: str):
    """Read one stored scan event: own events, or any event with SCAN_READ_ALL."""
    try:
        uuid.UUID(event_id)
    except ValueError:
        return _error("not_found", "the scan event was not found"), 404

    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            row = connection.execute(
                """
                SELECT event_id, event_timestamp, classification, risk, employee_id,
                       email_count, phone_count, keyword_count, received_at
                FROM scan_events
                WHERE event_id = %s
                """,
                (event_id,),
            ).fetchone()
    except psycopg.OperationalError:
        return _error("database_unavailable", "the database is not reachable"), 503

    if row is None:
        return _error("not_found", "the scan event was not found"), 404

    owner = row.get("employee_id")
    owner_str = str(owner) if owner is not None else None
    # Callers who may not read this event get the same 404 as for an unknown event_id,
    # so they cannot probe which event_ids exist. Legacy rows with no owner are readable
    # only with SCAN_READ_ALL.
    try:
        authorize_employee_access(owner_str if owner_str is not None else "")
    except AuthorizationError:
        return _error("not_found", "the scan event was not found"), 404

    return jsonify(
        {
            "event_id": str(row["event_id"]),
            "timestamp": row["event_timestamp"].isoformat(),
            "classification": row["classification"],
            "risk": row["risk"],
            "employee_id": owner_str,
            "counts": {
                "email": row["email_count"],
                "phone": row["phone_count"],
                "keyword": row["keyword_count"],
            },
            "received_at": row["received_at"].isoformat() if row["received_at"] is not None else None,
        }
    ), 200


@bp.get("/api/v1/scans")
@require_permission(Permission.SCAN_READ_OWN)
def list_scans():
    """List the caller's scan history, newest first, one page at a time.

    The scope comes from the authenticated credential: an employee only ever sees their own
    records, a caller with SCAN_READ_ALL may page over every record or filter by employee.
    Only approved metadata is returned: no document, filename, snippet or finding value.
    """
    try:
        params = parse_query_params(request.args)
    except QueryError as exc:
        return (
            jsonify(
                {
                    "error": "invalid_request",
                    "message": "the query parameters do not match the contract",
                    "details": exc.details,
                }
            ),
            400,
        )

    try:
        scope = resolve_read_scope(params.employee_id)
    except AuthorizationError as exc:
        return _error("forbidden", exc.description or "forbidden"), 403

    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            total = count_scan_events(
                connection,
                employee_ids=scope,
                date_from=params.date_from,
                date_to=params.date_to,
            )
            rows = list_scan_events(
                connection,
                employee_ids=scope,
                date_from=params.date_from,
                date_to=params.date_to,
                limit=params.limit,
                offset=params.offset,
            )
    except psycopg.OperationalError:
        return _error("database_unavailable", "the database is not reachable"), 503

    items = [_history_item(row) for row in rows]
    return (
        jsonify(
            {
                "items": items,
                "pagination": {
                    "limit": params.limit,
                    "offset": params.offset,
                    "total": total,
                    "count": len(items),
                    "has_more": params.offset + len(items) < total,
                },
                "scope": _scope_description(scope),
            }
        ),
        200,
    )


@bp.get("/api/v1/stats")
@require_permission(Permission.SCAN_STATS_READ)
def scan_statistics():
    """Aggregate statistics over the scan records the caller is authorized to read.

    Only aggregate numbers are returned: the number of scans, the summed counts per finding
    type and the number of scans per classification and per risk. No record content is exposed.
    """
    try:
        params = parse_query_params(request.args)
    except QueryError as exc:
        return (
            jsonify(
                {
                    "error": "invalid_request",
                    "message": "the query parameters do not match the contract",
                    "details": exc.details,
                }
            ),
            400,
        )

    try:
        scope = resolve_read_scope(params.employee_id)
    except AuthorizationError as exc:
        return _error("forbidden", exc.description or "forbidden"), 403

    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            aggregates = aggregate_scan_events(
                connection,
                employee_ids=scope,
                date_from=params.date_from,
                date_to=params.date_to,
            )
    except psycopg.OperationalError:
        return _error("database_unavailable", "the database is not reachable"), 503

    return (
        jsonify(
            {
                "totals": aggregates["totals"],
                "by_classification": aggregates["by_classification"],
                "by_risk": aggregates["by_risk"],
                "filters": {
                    "from": params.date_from.isoformat() if params.date_from else None,
                    "to": params.date_to.isoformat() if params.date_to else None,
                    "employee_id": params.employee_id,
                },
                "scope": _scope_description(scope),
            }
        ),
        200,
    )


def _history_item(row: dict) -> dict:
    """Reduce a stored row to the approved metadata fields."""
    owner = row.get("employee_id")
    return {
        "event_id": str(row["event_id"]),
        "timestamp": row["event_timestamp"].isoformat(),
        "classification": row["classification"],
        "risk": row["risk"],
        "employee_id": str(owner) if owner is not None else None,
        "counts": {
            "email": row["email_count"],
            "phone": row["phone_count"],
            "keyword": row["keyword_count"],
        },
    }


def _scope_description(scope: list[str] | None) -> dict:
    """Describe the scope that was applied, without revealing anything else."""
    if scope is None:
        return {"type": "all_authorized"}
    return {"type": "employees", "employee_ids": list(scope)}


def _error(code: str, message: str):
    return jsonify({"error": code, "message": message})
