"""Role-aware dashboard pages (SCRUM-32/33): organisation overview and own scan history.

Every page is a thin view over the cloud metadata API. The user signs in with their personal cloud
token; it is kept server-side (the browser cookie holds only a random session id) and every request is
re-authorised by the API, so hiding a link here is never the only protection (ADR-0012).
Pages show metadata only: no filenames, snippets, paths or finding values.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from functools import wraps

from flask import Blueprint, current_app, redirect, render_template, request, session, url_for

from securewaste.web.cloud_client import CloudError, get_json

bp = Blueprint("insights", __name__)

CLASSIFICATIONS = ("Public", "Internal", "Confidential", "Highly Confidential")
PAGE_SIZE = 20
FILTER_FETCH_CAP = 1000  # classification has no API filter: scan at most this many rows in the window
STATE_TEXT = {
    "not_configured": ("API not configured", "The cloud API address is not configured on this server."),
    "unavailable": ("Cloud API unavailable", "The cloud service could not be reached. Try again shortly."),
    "forbidden": ("Not permitted", "Your role may not open this view."),
    "invalid": ("Invalid request", "The filters were not accepted. Adjust them and retry."),
    "not_found": ("Not found", "This scan was not found."),
}


@dataclass
class Access:
    token: str
    scope: str  # "org" (statistics permitted) or "own" (own history only)
    role: str = "employee"  # "security_officer" / "admin" once the API confirmed it, "org" if unclear, else "employee"


# Server-side store: token never reaches the browser. Process-local by design for the local MVP.
_SESSIONS: dict[str, Access] = {}


def _current() -> Access | None:
    return _SESSIONS.get(session.get("sw_sid", ""))


def _sign_out() -> None:
    _SESSIONS.pop(session.pop("sw_sid", ""), None)


@bp.app_context_processor
def _inject_nav_access():
    """Every page's rail shows the signed-in role and Sign out, local pages included."""
    return {"nav_access": _current()}


def needs_access(scope: str | None = None, role: str | None = None):
    """Redirect to sign-in when there is no session; render 403 when the scope or role does not match.

    The check only saves a round trip: the API re-authorises every call it receives.
    """

    def decorate(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            access = _current()
            if access is None:
                return redirect(url_for("insights.login"))
            if (scope and access.scope != scope) or (role and access.role != role):
                return _state("forbidden", 403, access)
            return view(access, *args, **kwargs)

        return wrapper

    return decorate


def _state(kind: str, status: int, access: Access | None):
    title, message = STATE_TEXT[kind]
    return render_template("insights_state.html", kind=kind, title=title, message=message, access=access), status


def _call(access: Access, path: str, params: dict | None = None):
    """(data, None) or (None, error_response). 401 ends the session."""
    try:
        return get_json(current_app.config, access.token, path, params), None
    except CloudError as exc:
        if exc.kind == "unauthorized":
            _sign_out()
            return None, redirect(url_for("insights.login", expired=1))
        status = {"forbidden": 403, "not_found": 404, "invalid": 400}.get(exc.kind, 503)
        return None, _state(exc.kind, status, access)


@bp.route("/signin", methods=["GET", "POST"], endpoint="login")
def login():
    error = None
    if request.method == "POST":
        token = request.form.get("token", "").strip()
        if not token.startswith("swt_") or len(token) > 200:
            error = "Enter your personal access token (it starts with swt_)."
        else:
            access = _probe(token)
            if isinstance(access, str):
                error = access
            else:
                _sign_out()
                sid = secrets.token_urlsafe(32)
                _SESSIONS[sid] = access
                session["sw_sid"] = sid
                return redirect(url_for("insights.overview" if access.scope == "org" else "insights.history"))
    return render_template("insights_login.html", error=error, expired=bool(request.args.get("expired"))), (
        400 if error else 200
    )


def _probe(token: str) -> Access | str:
    """Decide the scope from the API itself: statistics allowed means organisation view."""
    try:
        get_json(current_app.config, token, "/api/v1/stats")
    except CloudError as exc:
        if exc.kind == "forbidden":
            return Access(token, "own")
        if exc.kind == "unauthorized":
            return "That token was not accepted. It may be wrong or expired."
        return STATE_TEXT.get(exc.kind, STATE_TEXT["unavailable"])[1]
    return Access(token, "org", _org_role(token))


def _org_role(token: str) -> str:
    """Only the Security Officer may read the audit log (403 for admin), so that call tells them apart.

    Anything unclear stays "org": no extra view is offered (fail closed).
    """
    try:
        get_json(current_app.config, token, "/api/v1/audit/events", {"limit": 1})
        return "security_officer"
    except CloudError as exc:
        return "admin" if exc.kind == "forbidden" else "org"


@bp.post("/signout")
def logout():
    _sign_out()
    return redirect(url_for("insights.login"))


def _day(name: str) -> date | None:
    try:
        return date.fromisoformat(request.args.get(name, ""))
    except ValueError:
        return None


def _window() -> tuple[dict, dict]:
    """Form values and the API date params. `to` is shown inclusive and sent exclusive (next day)."""
    start, end = _day("from"), _day("to")
    params = {}
    if start:
        params["from"] = datetime.combine(start, datetime.min.time(), UTC).isoformat()
    if end:
        params["to"] = datetime.combine(end + timedelta(days=1), datetime.min.time(), UTC).isoformat()
    return {"from": start.isoformat() if start else "", "to": end.isoformat() if end else ""}, params


def _page() -> int:
    try:
        return max(1, int(request.args.get("page", "1")))
    except ValueError:
        return 1


def _history(access: Access, params: dict, label: str | None):
    """One page of history. Without a classification filter the API paginates; with one we filter here."""
    page = _page()
    if not label:
        data, err = _call(access, "/api/v1/scans", {**params, "limit": PAGE_SIZE, "offset": (page - 1) * PAGE_SIZE})
        if err:
            return None, err
        return {"items": data["items"], "total": data["pagination"]["total"], "capped": False}, None
    rows: list[dict] = []
    offset = 0
    while offset < FILTER_FETCH_CAP:
        data, err = _call(access, "/api/v1/scans", {**params, "limit": 200, "offset": offset})
        if err:
            return None, err
        rows += [r for r in data["items"] if r["classification"] == label]
        if not data["pagination"]["has_more"]:
            break
        offset += 200
    else:
        return _slice(rows, page, capped=True), None
    return _slice(rows, page, capped=False), None


def _slice(rows: list[dict], page: int, capped: bool) -> dict:
    start = (page - 1) * PAGE_SIZE
    return {"items": rows[start : start + PAGE_SIZE], "total": len(rows), "capped": capped}


def _pager(total: int, page: int) -> dict:
    pages = max(1, -(-total // PAGE_SIZE))
    return {"page": page, "pages": pages, "has_prev": page > 1, "has_next": page < pages}


def _query(**overrides) -> dict:
    keep = {k: request.args.get(k, "") for k in ("from", "to", "classification")}
    keep.update(overrides)
    return {k: v for k, v in keep.items() if v not in ("", None)}


@bp.get("/admin")
@needs_access("org")
def overview(access: Access):
    form, params = _window()
    label = request.args.get("classification", "")
    if label not in CLASSIFICATIONS:
        label = ""
    stats, err = _call(access, "/api/v1/stats", params)
    if err:
        return err
    listing, err = _history(access, params, label or None)
    if err:
        return err
    page = _page()
    return render_template(
        "admin_overview.html",
        access=access,
        stats=stats,
        by_class={c: stats["by_classification"].get(c, 0) for c in CLASSIFICATIONS},
        by_risk=stats["by_risk"],
        listing=listing,
        pager_=_pager(listing["total"], page),
        form=form,
        label=label,
        classifications=CLASSIFICATIONS,
        query=_query,
    )


@bp.get("/history")
@needs_access("own")
def history(access: Access):
    form, params = _window()
    listing, err = _history(access, params, None)
    if err:
        return err
    page = _page()
    return render_template(
        "history.html",
        access=access,
        listing=listing,
        pager_=_pager(listing["total"], page),
        form=form,
        query=_query,
    )


@bp.get("/history/<event_id>")
@needs_access()
def scan_detail(access: Access, event_id: str):
    # The API decides ownership: another employee's event answers 404, same as an unknown id.
    scan, err = _call(access, f"/api/v1/scans/{event_id}")
    if err:
        return err
    return render_template("scan_detail.html", access=access, scan=scan)


@bp.get("/audit")
@needs_access("org", "security_officer")
def audit(access: Access):
    """Read-only audit log for the Security Officer: who did what, when, and the outcome. No secrets."""
    page = _page()
    data, err = _call(access, "/api/v1/audit/events", {"limit": PAGE_SIZE, "offset": (page - 1) * PAGE_SIZE})
    if err:
        return err
    return render_template(
        "audit.html",
        access=access,
        items=data["items"],
        total=data["pagination"]["total"],
        pager_=_pager(data["pagination"]["total"], page),
        query=_query,
    )
