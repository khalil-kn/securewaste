from __future__ import annotations

import re

from flask import Blueprint, current_app, jsonify, request
from psycopg import OperationalError

from cloud_api.audit_repository import (
    DEFAULT_PAGE_SIZE,
    MAX_OFFSET,
    MAX_PAGE_SIZE,
    count_audit_events,
    list_audit_events,
    list_audit_events_before,
)
from cloud_api.auth import Permission, require_permission
from cloud_api.db import open_connection

bp = Blueprint("security_audit", __name__)


def _parse_integer(value, minimum, maximum):
    if not re.fullmatch(r"[0-9]{1,5}", value):
        raise ValueError("invalid pagination")

    number = int(value)

    if not minimum <= number <= maximum:
        raise ValueError("invalid pagination")

    return number


@bp.get("/api/v1/audit/events")
@require_permission(Permission.AUDIT_READ)
def list_events():
    """Return approved audit metadata to security officers only."""

    if set(request.args) - {"limit", "offset", "before"}:
        return jsonify({"error": "invalid_query"}), 400

    if any(len(request.args.getlist(key)) != 1 for key in request.args):
        return jsonify({"error": "invalid_query"}), 400

    before = request.args.get("before")

    if before is not None and "offset" in request.args:
        return jsonify({"error": "invalid_query"}), 400

    try:
        limit = _parse_integer(
            request.args.get("limit", str(DEFAULT_PAGE_SIZE)),
            1,
            MAX_PAGE_SIZE,
        )

        offset = _parse_integer(
            request.args.get("offset", "0"),
            0,
            MAX_OFFSET,
        )

    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400

    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")

            total = count_audit_events(connection)

            if before is not None:
                rows = list_audit_events_before(
                    connection,
                    before_id=before,
                    limit=limit,
                )
            else:
                rows = list_audit_events(
                    connection,
                    limit=limit,
                    offset=offset,
                )

    except ValueError:
        return jsonify({"error": "invalid_cursor"}), 400

    except OperationalError:
        return jsonify({"error": "database_unavailable"}), 503

    items = [
        {
            "audit_id": str(row["audit_id"]),
            "occurred_at": row["occurred_at"].isoformat(),
            "actor_id": (str(row["actor_id"]) if row["actor_id"] is not None else None),
            "action": row["action"],
            "outcome": row["outcome"],
            "correlation_id": str(row["correlation_id"]),
        }
        for row in rows
    ]

    next_offset = offset + len(items)

    return jsonify(
        {
            "items": items,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "total": total,
                "has_more": (len(items) == limit if before is not None else next_offset < total),
                "next_before": (items[-1]["audit_id"] if len(items) == limit else None),
                "next_offset": (
                    next_offset if before is None and next_offset < total and next_offset <= MAX_OFFSET else None
                ),
            },
        }
    )
