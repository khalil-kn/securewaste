"""Administrator-only employee and credential management."""

from __future__ import annotations

import os
from functools import wraps
from uuid import UUID

from flask import Blueprint, current_app, g, jsonify, request
from psycopg import OperationalError

from cloud_api.audit import record_operation_success
from cloud_api.auth import (
    DEFAULT_MAX_TTL_SECONDS,
    Permission,
    Role,
    current_principal,
    hash_token,
    require_permission,
)
from cloud_api.credential_repository import (
    change_role,
    create_employee,
    deactivate_employee,
    get_credential,
    get_employee,
    has_usable_admin,
    issue_credential,
    list_credentials,
    lock_credential_management,
    lookup_credential,
    revoke_credential,
    rotate_credential,
)
from cloud_api.db import open_connection

bp = Blueprint("credential_management", __name__)


class ManagementError(Exception):
    """Safe management error."""

    def __init__(self, code, status):
        super().__init__(code)
        self.code = code
        self.status = status


def _error(code, status):
    return jsonify({"error": code}), status


def _identifier(value):
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise ManagementError("invalid_identifier", 400) from None


def _body(*fields):
    if not request.is_json:
        raise ManagementError("unsupported_media_type", 415)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict) or set(payload) != set(fields):
        raise ManagementError("invalid_request", 400)

    return payload


def _role(payload):
    try:
        return Role(payload["role"])
    except (ValueError, TypeError):
        raise ManagementError("invalid_role", 400) from None


def _ttl(payload):
    ttl = payload["ttl_seconds"]

    try:
        maximum = int(
            os.getenv(
                "CLOUD_API_MAX_TOKEN_TTL_SECONDS",
                str(DEFAULT_MAX_TTL_SECONDS),
            )
        )
    except ValueError:
        raise ManagementError("invalid_configuration", 503) from None

    maximum = min(maximum, DEFAULT_MAX_TTL_SECONDS)

    if type(ttl) is not int or not 1 <= ttl <= maximum:
        raise ManagementError("invalid_credential_lifetime", 400)

    return ttl


def _serialize(row):
    return {
        key: (value.isoformat() if hasattr(value, "isoformat") else str(value) if isinstance(value, UUID) else value)
        for key, value in row.items()
    }


def _admin_required(view):
    @wraps(view)
    @require_permission(Permission.USER_ADMIN)
    def wrapper(*args, **kwargs):
        if current_app.config.get("CLOUD_AUTH_MODE") != "database":
            return _error("database_authentication_required", 503)

        try:
            with open_connection(current_app.config["CLOUD_DATABASE_URL"]) as connection:
                lock_credential_management(connection)

                # Recheck authorization after obtaining the transaction lock.
                token = request.headers["Authorization"].split()[1]
                actor = lookup_credential(connection, hash_token(token))

                if actor is None:
                    raise ManagementError("invalid_credentials", 401)

                if actor["role"] != Role.ADMIN.value or str(actor["employee_id"]) != current_principal().employee_id:
                    raise ManagementError("forbidden", 403)

                response = view(connection, *args, **kwargs)

                record_operation_success(connection)
                connection.commit()
                g.operation_audited = True
                return response

        except ManagementError as exc:
            return _error(exc.code, exc.status)

        except OperationalError:
            return _error("database_unavailable", 503)

    return wrapper


@bp.post("/api/v1/employees")
@_admin_required
def provision_employee(connection):
    role = _role(_body("role"))
    employee = create_employee(connection, role)
    return jsonify(_serialize(employee)), 201


@bp.get("/api/v1/employees/<employee_id>")
@_admin_required
def read_employee(connection, employee_id):
    employee = get_employee(connection, _identifier(employee_id))

    if employee is None:
        raise ManagementError("employee_not_found", 404)

    return jsonify(_serialize(employee))


@bp.patch("/api/v1/employees/<employee_id>/role")
@_admin_required
def update_employee_role(connection, employee_id):
    employee_id = _identifier(employee_id)
    role = _role(_body("role"))

    employee = change_role(connection, employee_id, role)

    if employee is None:
        raise ManagementError("employee_not_found", 404)

    if not has_usable_admin(connection):
        raise ManagementError("administrator_lockout", 409)

    return jsonify(_serialize(employee))


@bp.post("/api/v1/employees/<employee_id>/credentials")
@_admin_required
def provision_credential(connection, employee_id):
    employee_id = _identifier(employee_id)
    ttl = _ttl(_body("ttl_seconds"))

    try:
        token, credential = issue_credential(connection, employee_id, ttl)
    except ValueError:
        raise ManagementError("employee_unavailable", 404) from None

    return jsonify(
        {
            "token": token,
            "credential": _serialize(credential),
        }
    ), 201


@bp.get("/api/v1/employees/<employee_id>/credentials")
@_admin_required
def read_credentials(connection, employee_id):
    employee_id = _identifier(employee_id)

    if get_employee(connection, employee_id) is None:
        raise ManagementError("employee_not_found", 404)

    credentials = list_credentials(connection, employee_id)

    return jsonify(
        {
            "items": [_serialize(row) for row in credentials],
        }
    )


@bp.post("/api/v1/credentials/<credential_id>/revoke")
@_admin_required
def revoke(connection, credential_id):
    credential_id = _identifier(credential_id)

    if get_credential(connection, credential_id) is None:
        raise ManagementError("credential_not_found", 404)

    if not revoke_credential(connection, credential_id):
        raise ManagementError("credential_already_revoked", 409)

    if not has_usable_admin(connection):
        raise ManagementError("administrator_lockout", 409)

    return jsonify({"status": "revoked"})


@bp.post("/api/v1/credentials/<credential_id>/rotate")
@_admin_required
def rotate(connection, credential_id):
    credential_id = _identifier(credential_id)
    ttl = _ttl(_body("ttl_seconds"))

    try:
        token, credential = rotate_credential(connection, credential_id, ttl)
    except ValueError:
        raise ManagementError("credential_unavailable", 409) from None

    if not has_usable_admin(connection):
        raise ManagementError("administrator_lockout", 409)

    return jsonify(
        {
            "token": token,
            "credential": _serialize(credential),
        }
    ), 201


@bp.post("/api/v1/employees/<employee_id>/deactivate")
@_admin_required
def deactivate(connection, employee_id):
    employee_id = _identifier(employee_id)

    if get_employee(connection, employee_id) is None:
        raise ManagementError("employee_not_found", 404)

    if not deactivate_employee(connection, employee_id):
        raise ManagementError("employee_already_inactive", 409)

    if not has_usable_admin(connection):
        raise ManagementError("administrator_lockout", 409)

    return jsonify({"status": "deactivated"})
