"""Administrator security pages (SCRUM-34/35): employees, credentials and the detection policy.

Thin forms over the cloud API. Authorization is the API's job (administrator only, rechecked under a
lock there); this layer only hides what the user may not use and shows safe messages. A new token is
rendered once in the response that creates it. It is never put in a URL, a redirect, the session or a log.
"""

from __future__ import annotations

import uuid

from flask import Blueprint, current_app, redirect, render_template, request, url_for

from securewaste.core.security_policy import SUPPORTED_CATEGORIES, default_policy
from securewaste.web.cloud_client import CloudError, request_json
from securewaste.web.routes_insights import Access, _sign_out, needs_access

bp = Blueprint("security_admin", __name__, url_prefix="/security")

ROLES = ("employee", "admin", "security_officer")
LIFETIMES = {"1": 86400, "7": 7 * 86400, "30": 30 * 86400, "90": 90 * 86400}
OPTIONAL_CATEGORIES = ("confidentiality_label", "keyword")
MESSAGES = {
    "administrator_lockout": "Refused: this would leave no usable administrator.",
    "employee_not_found": "No employee with that id.",
    "credential_not_found": "No credential with that id.",
    "credential_already_revoked": "That credential is already revoked.",
    "credential_unavailable": "That credential cannot be rotated (revoked, expired or inactive).",
    "employee_unavailable": "That employee is inactive or does not exist.",
    "employee_already_inactive": "That employee is already deactivated.",
    "invalid_credential_lifetime": "Choose one of the offered lifetimes.",
    "invalid_role": "Choose one of the offered roles.",
    "invalid_policy": "The policy was rejected. Check the keywords and recommendations.",
    "policy_version_conflict": "Someone published a newer policy. Reload this page and try again.",
    "database_authentication_required": "The cloud API is not in database authentication mode.",
    "forbidden": "You are not permitted to do this.",
    "database_unavailable": "The cloud database is unavailable. Try again shortly.",
}
GENERIC = "The cloud refused the request."


def _api(access: Access, method: str, path: str, body: dict | None = None):
    """(data, None) or (None, (message, status)). A 401 ends the session; the caller redirects."""
    try:
        return request_json(current_app.config, access.token, method, path, body=body), None
    except CloudError as exc:
        if exc.kind == "unauthorized":
            _sign_out()
            return None, ("", 401)
        if exc.kind == "unavailable" or exc.kind == "not_configured":
            return None, ("The cloud API is unavailable. Try again shortly.", 503)
        status = {"forbidden": 403, "not_found": 404, "conflict": 409}.get(exc.kind, 400)
        return None, (MESSAGES.get(exc.code or "", GENERIC), status)


def _expired():
    return redirect(url_for("insights.login", expired=1))


def _uuid(value: str) -> str | None:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _confirmed() -> bool:
    return request.form.get("confirm") == "yes"


# ---- policy -------------------------------------------------------------------------------------------


def _policy_form() -> dict:
    """The submitted form as a policy payload. The cloud validates it; nothing is trusted here."""
    chosen = [c for c in SUPPORTED_CATEGORIES if c not in OPTIONAL_CATEGORIES or request.form.get(f"cat_{c}") == "on"]
    keywords = [k.strip() for k in request.form.get("keywords", "").splitlines() if k.strip()]
    recs = {c: request.form.get(f"rec_{c}", "") for c in chosen}
    return {"categories": chosen, "keywords": keywords, "recommendations": recs}


def _render_security(access: Access, *, message=None, status=200, policy_data=None, form_policy=None, ok=None):
    if policy_data is None:
        policy_data, err = _api(access, "GET", "/api/v1/policy")
        if err:
            if err[1] == 401:
                return _expired()
            policy_data, message, status = None, message or err[0], err[1] if status == 200 else status
    shown = form_policy or (policy_data or {}).get("policy") or default_policy()
    fallback = default_policy()["recommendations"]
    return (
        render_template(
            "security_admin.html",
            access=access,
            version=(policy_data or {}).get("version"),
            policy=shown,
            recs={c: shown["recommendations"].get(c) or fallback[c] for c in SUPPORTED_CATEGORIES},
            categories=SUPPORTED_CATEGORIES,
            optional=OPTIONAL_CATEGORIES,
            roles=ROLES,
            message=message,
            ok=ok,
        ),
        status,
    )


@bp.get("")
@needs_access("org", "admin")
def index(access: Access):
    return _render_security(access, ok=request.args.get("ok"))


@bp.post("/policy")
@needs_access("org", "admin")
def publish_policy(access: Access):
    try:
        expected = int(request.form.get("expected_version", ""))
    except ValueError:
        return _render_security(access, message="The page is out of date. Reload and try again.", status=400)
    payload = _policy_form()
    _, err = _api(access, "PUT", "/api/v1/policy", {"expected_version": expected, "policy": payload})
    if err:
        if err[1] == 401:
            return _expired()
        return _render_security(access, message=err[0], status=err[1], form_policy=payload)
    return redirect(url_for("security_admin.index", ok="Policy published."))


# ---- employees and credentials ------------------------------------------------------------------------


@bp.post("/employees")
@needs_access("org", "admin")
def create_employee(access: Access):
    data, err = _api(access, "POST", "/api/v1/employees", {"role": request.form.get("role", "")})
    if err:
        return _expired() if err[1] == 401 else _render_security(access, message=err[0], status=err[1])
    return redirect(url_for("security_admin.employee", employee_id=data["employee_id"], ok="Employee created."))


@bp.get("/lookup")
@needs_access("org", "admin")
def lookup(access: Access):
    found = _uuid(request.args.get("employee_id", "").strip())
    if not found:
        return _render_security(access, message="Enter a valid employee id (a UUID).", status=400)
    return redirect(url_for("security_admin.employee", employee_id=found))


def _render_employee(access: Access, employee_id: str, *, message=None, status=200, token=None, ok=None):
    employee, err = _api(access, "GET", f"/api/v1/employees/{employee_id}")
    if err:
        return _expired() if err[1] == 401 else _render_security(access, message=err[0], status=err[1])
    creds, err = _api(access, "GET", f"/api/v1/employees/{employee_id}/credentials")
    if err:
        return _expired() if err[1] == 401 else _render_security(access, message=err[0], status=err[1])
    return (
        render_template(
            "security_employee.html",
            access=access,
            employee=employee,
            credentials=creds["items"],
            roles=ROLES,
            lifetimes=LIFETIMES,
            message=message,
            ok=ok,
            new_token=token,
        ),
        status,
    )


@bp.get("/employees/<employee_id>")
@needs_access("org", "admin")
def employee(access: Access, employee_id: str):
    if not _uuid(employee_id):
        return _render_security(access, message="Enter a valid employee id (a UUID).", status=404)
    return _render_employee(access, employee_id, ok=request.args.get("ok"))


def _act(access: Access, employee_id: str, method: str, path: str, body=None, *, ok: str, confirm=False):
    """Run one change and show the employee page again. `confirm` demands the irreversible-action box."""
    if not _uuid(employee_id):
        return _render_security(access, message="Enter a valid employee id (a UUID).", status=404)
    if confirm and not _confirmed():
        return _render_employee(access, employee_id, message="Tick the confirmation box to continue.", status=400)
    data, err = _api(access, method, path, body)
    if err:
        return _expired() if err[1] == 401 else _render_employee(access, employee_id, message=err[0], status=err[1])
    return data


@bp.post("/employees/<employee_id>/role")
@needs_access("org", "admin")
def change_role(access: Access, employee_id: str):
    path = f"/api/v1/employees/{employee_id}/role"
    done = _act(access, employee_id, "PATCH", path, {"role": request.form.get("role", "")}, ok="Role changed.")
    return done if not isinstance(done, dict) else _render_employee(access, employee_id, ok="Role changed.")


@bp.post("/employees/<employee_id>/deactivate")
@needs_access("org", "admin")
def deactivate(access: Access, employee_id: str):
    path = f"/api/v1/employees/{employee_id}/deactivate"
    done = _act(access, employee_id, "POST", path, ok="Employee deactivated.", confirm=True)
    return done if not isinstance(done, dict) else _render_employee(access, employee_id, ok="Employee deactivated.")


def _ttl() -> int | None:
    return LIFETIMES.get(request.form.get("days", ""))


@bp.post("/employees/<employee_id>/credentials")
@needs_access("org", "admin")
def issue_credential(access: Access, employee_id: str):
    ttl = _ttl()
    if ttl is None:
        return _render_employee(access, employee_id, message=MESSAGES["invalid_credential_lifetime"], status=400)
    path = f"/api/v1/employees/{employee_id}/credentials"
    done = _act(access, employee_id, "POST", path, {"ttl_seconds": ttl}, ok="")
    if not isinstance(done, dict):
        return done
    return _render_employee(access, employee_id, token=done["token"], ok="Credential issued.", status=201)


@bp.post("/employees/<employee_id>/credentials/<credential_id>/rotate")
@needs_access("org", "admin")
def rotate_credential(access: Access, employee_id: str, credential_id: str):
    ttl = _ttl()
    if ttl is None or not _uuid(credential_id):
        return _render_employee(access, employee_id, message=MESSAGES["invalid_credential_lifetime"], status=400)
    path = f"/api/v1/credentials/{_uuid(credential_id)}/rotate"
    done = _act(access, employee_id, "POST", path, {"ttl_seconds": ttl}, ok="", confirm=True)
    if not isinstance(done, dict):
        return done
    return _render_employee(access, employee_id, token=done["token"], ok="Credential rotated.", status=201)


@bp.post("/employees/<employee_id>/credentials/<credential_id>/revoke")
@needs_access("org", "admin")
def revoke_credential(access: Access, employee_id: str, credential_id: str):
    if not _uuid(credential_id):
        return _render_employee(access, employee_id, message=MESSAGES["credential_not_found"], status=404)
    path = f"/api/v1/credentials/{_uuid(credential_id)}/revoke"
    done = _act(access, employee_id, "POST", path, ok="Credential revoked.", confirm=True)
    return done if not isinstance(done, dict) else _render_employee(access, employee_id, ok="Credential revoked.")
