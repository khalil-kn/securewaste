"""Dashboard pages (SCRUM-32/33): access states, role scoping, filters, pagination, metadata-only output."""

import pytest

from securewaste.web import routes_insights
from securewaste.web.cloud_client import CloudError

ORG, OWN, SO = "swt_org", "swt_own", "swt_so"  # ORG is an admin, SO a security officer


def scan(i, label="Internal", risk=None):
    return {
        "event_id": f"00000000-0000-4000-8000-{i:012d}",
        "timestamp": f"2026-12-0{1 + i % 3}T10:00:00+00:00",
        "classification": label,
        "risk": risk,
        "employee_id": None,
        "counts": {"email": i, "phone": 0, "keyword": 1},
    }


LABELS = ["Public", "Internal", "Confidential", "Highly Confidential"]
ROWS = [scan(i, LABELS[i % 4], [None, "Low", "High"][i % 3]) for i in range(45)]


AUDIT = [
    {
        "audit_id": f"00000000-0000-4000-8000-{i:012d}",
        "occurred_at": "2026-12-03T10:00:00+00:00",
        "actor_id": None if i % 5 == 0 else "aaaaaaaa-0000-4000-8000-000000000001",
        "action": "credential.issue",
        "outcome": "success" if i % 2 else "failure",
        "correlation_id": f"bbbbbbbb-0000-4000-8000-{i:012d}",
    }
    for i in range(25)
]


class FakeCloud:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, config, token, path, params=None):
        params = params or {}
        self.calls.append((token, path, dict(params)))
        if self.fail:
            raise CloudError(self.fail)
        if token not in (ORG, OWN, SO):
            raise CloudError("unauthorized")
        if path == "/api/v1/audit/events":
            if token != SO:
                raise CloudError("forbidden")
            off, lim = int(params.get("offset", 0)), int(params.get("limit", 50))
            page = AUDIT[off : off + lim]
            return {"items": page, "pagination": {"total": len(AUDIT), "has_more": off + len(page) < len(AUDIT)}}
        if path == "/api/v1/stats":
            if token == OWN:
                raise CloudError("forbidden")
            by_class = {}
            by_risk = {}
            for r in ROWS:
                by_class[r["classification"]] = by_class.get(r["classification"], 0) + 1
                by_risk[r["risk"] or "unrated"] = by_risk.get(r["risk"] or "unrated", 0) + 1
            return {"totals": {"scans": len(ROWS)}, "by_classification": by_class, "by_risk": by_risk}
        if path == "/api/v1/scans":
            rows = ROWS if token == ORG else ROWS[:7]
            off, lim = int(params.get("offset", 0)), int(params.get("limit", 50))
            page = rows[off : off + lim]
            return {"items": page, "pagination": {"total": len(rows), "has_more": off + len(page) < len(rows)}}
        event_id = path.rsplit("/", 1)[1]
        rows = ROWS if token == ORG else ROWS[:7]
        for r in rows:
            if r["event_id"] == event_id:
                return r
        raise CloudError("not_found")


@pytest.fixture
def cloud(monkeypatch):
    fake = FakeCloud()
    monkeypatch.setattr(routes_insights, "get_json", fake)
    routes_insights._SESSIONS.clear()
    return fake


@pytest.fixture
def client(app_factory, cloud):
    return app_factory(WTF_CSRF_ENABLED=False).test_client()


def sign_in(client, token):
    return client.post("/signin", data={"token": token})


def test_pages_redirect_to_sign_in_without_session(client):
    for path in ("/admin", "/history", f"/history/{ROWS[0]['event_id']}"):
        r = client.get(path)
        assert r.status_code == 302 and r.headers["Location"].endswith("/signin")


def test_sign_in_routes_by_role_and_keeps_token_out_of_the_browser(client):
    r = sign_in(client, ORG)
    assert r.headers["Location"].endswith("/admin")
    assert ORG not in client.get("/admin").get_data(as_text=True)
    assert ORG not in str(client.get_cookie("session"))
    assert sign_in(client, OWN).headers["Location"].endswith("/history")


@pytest.mark.parametrize("token", ["", "nope", "swt_wrong"])
def test_sign_in_rejects_bad_token(client, token):
    r = sign_in(client, token)
    assert r.status_code == 400 and "swt_wrong" not in r.get_data(as_text=True)


def test_employee_cannot_open_org_views(client, cloud):
    sign_in(client, OWN)
    cloud.calls.clear()
    r = client.get("/admin")
    assert r.status_code == 403 and "Not permitted" in r.get_data(as_text=True)
    assert cloud.calls == []  # refused before any org-wide data is requested
    assert "/admin" not in client.get("/history").get_data(as_text=True)


def test_org_user_is_sent_away_from_own_history(client):
    sign_in(client, ORG)
    assert client.get("/history").status_code == 403


def test_overview_counts_reconcile_and_null_risk_is_not_rated(client):
    sign_in(client, ORG)
    html = client.get("/admin").get_data(as_text=True)
    assert f'<b class="sw-num">{len(ROWS)}</b>' in html
    for label in LABELS:
        n = sum(r["classification"] == label for r in ROWS)
        assert (
            f'<b class="sw-num">{n}</b></span><span class="si-sr">{n} scans</span><span class="plac-n">{label}</span>'
            in html
        )
    unrated = sum(r["risk"] is None for r in ROWS)
    assert f'<b class="sw-num">{unrated}</b><span>Risk: Not rated</span>' in html
    assert "Not rated" in html


def test_classification_filter_and_pagination(client, cloud):
    sign_in(client, ORG)
    html = client.get("/admin?classification=Public").get_data(as_text=True)
    expected = sum(r["classification"] == "Public" for r in ROWS)
    assert html.count("<tr>") - 1 == min(expected, 20)
    assert "Internal</td>" not in html
    page2 = client.get("/admin?page=2").get_data(as_text=True)
    assert "Page 2 of 3" in page2 and 'rel="prev"' in page2 and 'rel="next"' in page2
    assert any(c[2].get("offset") == 20 and c[2].get("limit") == 20 for c in cloud.calls)


def test_date_filter_sends_inclusive_end_as_exclusive_next_day(client, cloud):
    sign_in(client, ORG)
    client.get("/admin?from=2026-12-01&to=2026-12-03")
    params = [c[2] for c in cloud.calls if c[1] == "/api/v1/stats"][-1]
    assert params["from"].startswith("2026-12-01T00:00:00") and params["to"].startswith("2026-12-04T00:00:00")


def test_employee_history_detail_and_cross_employee_denied(client):
    sign_in(client, OWN)
    html = client.get("/history").get_data(as_text=True)
    assert "7 scans" in html and "Page" not in html
    assert client.get(f"/history/{ROWS[0]['event_id']}").status_code == 200
    other = client.get(f"/history/{ROWS[30]['event_id']}")  # not this employee's: API says 404
    assert other.status_code == 404


def test_detail_is_metadata_only(client):
    sign_in(client, ORG)
    html = client.get(f"/history/{ROWS[1]['event_id']}").get_data(as_text=True)
    for word in ("filename", "snippet", "file name"):
        assert word not in html.lower()


def test_expired_token_ends_session(client, cloud):
    sign_in(client, ORG)
    routes_insights._SESSIONS[next(iter(routes_insights._SESSIONS))].token = "swt_expired"  # noqa: S105 - dummy test value
    r = client.get("/admin")
    assert r.status_code == 302 and "expired=1" in r.headers["Location"]
    assert client.get("/admin").headers["Location"].endswith("/signin")


@pytest.mark.parametrize("kind,status", [("unavailable", 503), ("not_configured", 503), ("invalid", 400)])
def test_api_failures_show_safe_state(client, cloud, kind, status):
    sign_in(client, ORG)
    cloud.fail = kind
    r = client.get("/admin")
    assert r.status_code == status and 'data-state="' + kind + '"' in r.get_data(as_text=True)


def test_logout_requires_post_and_clears_session(client):
    sign_in(client, ORG)
    assert client.get("/signout").status_code == 405
    client.post("/signout")
    assert client.get("/admin").status_code == 302


def test_csrf_enforced_on_sign_in(app_factory, cloud):
    c = app_factory().test_client()  # CSRF on
    assert c.post("/signin", data={"token": ORG}).status_code == 400


def test_security_officer_sees_read_only_audit_log(client):
    sign_in(client, SO)
    nav = client.get("/admin").get_data(as_text=True)
    assert 'href="/audit"' in nav
    html = client.get("/audit").get_data(as_text=True)
    assert "25 events" in html and "credential.issue" in html and "Page 1 of 2" in html
    assert "system" in html  # events without an actor
    assert "aaaaaaaa-0000" not in html  # actor ids are shortened
    assert client.post("/audit").status_code == 405  # read-only


def test_admin_and_employee_cannot_open_audit_and_do_not_see_the_link(client, cloud):
    sign_in(client, ORG)
    assert 'href="/audit"' not in client.get("/admin").get_data(as_text=True)
    cloud.calls.clear()
    assert client.get("/audit").status_code == 403
    assert cloud.calls == []
    sign_in(client, OWN)
    assert client.get("/audit").status_code == 403


def test_unclear_audit_probe_fails_closed(client, cloud, monkeypatch):
    real = cloud

    def flaky(config, token, path, params=None):
        if path == "/api/v1/audit/events":
            raise CloudError("unavailable")
        return real(config, token, path, params)

    monkeypatch.setattr(routes_insights, "get_json", flaky)
    sign_in(client, SO)
    assert client.get("/audit").status_code == 403
