"""Authenticated security policy retrieval and administration."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from psycopg import OperationalError

from cloud_api.auth import Permission, current_principal, require_permission
from cloud_api.db import open_connection
from cloud_api.policy_repository import (
    PolicyConflict,
    get_current_policy,
    publish_policy,
)
from cloud_api.routes_credentials import ManagementError, _admin_required
from securewaste.core.security_policy import PolicyError

bp = Blueprint("security_policy", __name__)


@bp.get("/api/v1/policy")
@require_permission(Permission.POLICY_READ)
def read_policy():
    try:
        with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
            policy = get_current_policy(connection)
    except (OperationalError, PolicyError):
        return jsonify({"error": "policy_unavailable"}), 503

    return jsonify(policy)


@bp.put("/api/v1/policy")
@_admin_required
def update_policy(connection):
    if not request.is_json:
        raise ManagementError("unsupported_media_type", 415)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict) or set(payload) != {
        "expected_version",
        "policy",
    }:
        raise ManagementError("invalid_request", 400)

    try:
        policy = publish_policy(
            connection,
            payload=payload["policy"],
            actor_id=current_principal().employee_id,
            expected_version=payload["expected_version"],
        )
    except PolicyConflict:
        raise ManagementError("policy_version_conflict", 409) from None
    except (PolicyError, ValueError):
        raise ManagementError("invalid_policy", 400) from None

    return jsonify(policy)
