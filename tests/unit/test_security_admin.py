"""Administrator security pages (SCRUM-34/35): authorization, confirmations, one-time token, policy form."""

import re

import pytest

from securewaste.core.security_policy import default_policy
from securewaste.web import routes_insights, routes_security
from securewaste.web.cloud_client import CloudError

ADMIN, OFFICER, EMPLOYEE = "swt_admin", "swt_officer", "swt_employee"  # noqa: S105 - dummy test values
EID = "11111111-1111-4111-8111-111111111111"
CID = "22222222-2222-4222-8222-222222222222"
SECRET = "swt_SECRET_ISSUED_TOKEN_123"  # noqa: S105 - dummy test value


class FakeCloud:
    def __init__(self):
        self.calls = []
        self.error = None  # (kind, code) raised by the next write
        self.revoked = False

    # sign-in probes
    def get_json(self, config, token, path, params=None):
        if token == EMPLOYEE and path == "/api/v1/stats":
            raise CloudError("forbidden")
        if path == "/api/v1/audit/events" and token != OFFICER:
            raise CloudError("forbidden")
        return {}

    def request_json(self, config, token, method, path, params=None, body=None):
        self.calls.append((method, path, body))
        if token != ADMIN:
            raise CloudError("forbidden", "forbidden")
        if method != "GET" and self.error:
            kind, code = self.error
            raise CloudError(kind, code)
        if path == "/api/v1/policy" and method == "GET":
            return {"version": 3, "schema_version": 1, "policy": default_policy(["Project Falcon"])}
        if path == "/api/v1/policy":
            return {"version": 4}
        if path == "/api/v1/employees":
            return {"employee_id": EID, "role": body["role"], "active": True}
        if path == f"/api/v1/employees/{EID}" and method == "GET":
            return {"employee_id": EID, "role": "employee", "active": True}
        if path == f"/api/v1/employees/{EID}/credentials" and method == "GET":
            return {
                "items": [
                    {
                        "credential_id": CID,
                        "created_at": "2026-12-01T10:00:00+00:00",
                        "expires_at": "2027-01-01T10:00:00+00:00",
                        "revoked_at": "2026-12-02T10:00:00+00:00" if self.revoked else None,
                    }
                ]
            }
        if path.endswith("/credentials") or path.endswith("/rotate"):
            return {"token": SECRET, "credential": {}}
        return {"status": "ok"}

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


@pytest.fixture
def cloud(monkeypatch):
    fake = FakeCloud()
    monkeypatch.setattr(routes_insights, "get_json", fake.get_json)
    monkeypatch.setattr(routes_security, "request_json", fake.request_json)
    routes_insights._SESSIONS.clear()
    return fake


@pytest.fixture
def client(app_factory, cloud):
    return app_factory(WTF_CSRF_ENABLED=False).test_client()


def sign_in(client, token):
    client.post("/signin", data={"token": token})


EMP = f"/security/employees/{EID}"


@pytest.mark.parametrize("token", [OFFICER, EMPLOYEE])
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/security"),
        ("get", EMP),
        ("post", "/security/employees"),
        ("post", "/security/policy"),
        ("post", f"{EMP}/credentials"),
        ("post", f"{EMP}/deactivate"),
        ("post", f"{EMP}/credentials/{CID}/revoke"),
    ],
)
def test_only_admins_reach_security_pages(client, cloud, token, method, path):
    sign_in(client, token)
    r = getattr(client, method)(path, data={"confirm": "yes", "days": "7", "role": "admin"})
    assert r.status_code == 403
    assert cloud.writes() == []


def test_anonymous_is_sent_to_sign_in(client):
    assert client.post("/security/employees", data={"role": "admin"}).status_code == 302


def test_security_link_is_only_for_admins(client):
    sign_in(client, ADMIN)
    assert 'href="/security"' in client.get("/security").get_data(as_text=True)
    sign_in(client, OFFICER)
    assert 'href="/security"' not in client.get("/security").get_data(as_text=True)  # the 403 page


def test_create_employee_redirects_without_secrets(client, cloud):
    sign_in(client, ADMIN)
    r = client.post("/security/employees", data={"role": "security_officer"})
    assert r.status_code == 302 and r.headers["Location"].startswith(EMP)
    assert cloud.writes() == [("POST", "/api/v1/employees", {"role": "security_officer"})]


def test_issued_token_is_shown_once_and_never_leaks(client):
    sign_in(client, ADMIN)
    r = client.post(f"{EMP}/credentials", data={"days": "7"})
    html = r.get_data(as_text=True)
    assert r.status_code == 201 and SECRET in html and "shown only once" in html
    assert r.headers["Cache-Control"] == "no-store"
    assert SECRET not in client.get(EMP).get_data(as_text=True)
    assert SECRET not in str(client.get_cookie("session"))


def test_lifetime_is_limited_to_offered_choices(client, cloud):
    sign_in(client, ADMIN)
    r = client.post(f"{EMP}/credentials", data={"days": "9999"})
    assert r.status_code == 400 and cloud.writes() == []


@pytest.mark.parametrize("action", ["deactivate", f"credentials/{CID}/revoke", f"credentials/{CID}/rotate"])
def test_irreversible_actions_need_confirmation(client, cloud, action):
    sign_in(client, ADMIN)
    assert client.post(f"{EMP}/{action}", data={"days": "7"}).status_code == 400
    assert cloud.writes() == []
    assert client.post(f"{EMP}/{action}", data={"days": "7", "confirm": "yes"}).status_code in (200, 201)
    assert len(cloud.writes()) == 1


def test_lockout_and_unknown_codes_become_safe_messages(client, cloud):
    sign_in(client, ADMIN)
    cloud.error = ("conflict", "administrator_lockout")
    r = client.post(f"{EMP}/role", data={"role": "employee"})
    assert r.status_code == 409 and "no usable administrator" in r.get_data(as_text=True)
    cloud.error = ("invalid", "surprise_code")
    assert "The cloud refused the request." in client.post(f"{EMP}/role", data={"role": "x"}).get_data(as_text=True)


def test_bad_ids_are_rejected_before_any_call(client, cloud):
    sign_in(client, ADMIN)
    assert client.get("/security/employees/not-a-uuid").status_code == 404
    assert client.get("/security/lookup?employee_id=nope").status_code == 400
    assert client.post(f"{EMP}/credentials/nope/revoke", data={"confirm": "yes"}).status_code == 404
    assert cloud.calls == [] or all(c[0] == "GET" for c in cloud.calls)


def test_policy_form_sends_version_keywords_and_mandatory_categories(client, cloud):
    sign_in(client, ADMIN)
    html = client.get("/security").get_data(as_text=True)
    assert "version 3" in html and "Project Falcon" in html
    form = {"expected_version": "3", "cat_keyword": "on", "keywords": " Alpha \n\nBeta\n"}
    form.update({f"rec_{c}": f"do {c}" for c in default_policy()["categories"]})
    r = client.post("/security/policy", data=form)
    assert r.status_code == 302
    _, _, body = cloud.writes()[0]
    assert body["expected_version"] == 3
    policy = body["policy"]
    assert policy["keywords"] == ["Alpha", "Beta"]
    assert {"email", "phone", "payment_card", "iban", "secret", "keyword"} <= set(policy["categories"])
    assert "confidentiality_label" not in policy["categories"]  # unticked optional category


def test_policy_conflict_keeps_the_edits(client, cloud):
    sign_in(client, ADMIN)
    cloud.error = ("conflict", "policy_version_conflict")
    r = client.post("/security/policy", data={"expected_version": "3", "cat_keyword": "on", "keywords": "KeepMe"})
    html = r.get_data(as_text=True)
    assert r.status_code == 409 and "newer policy" in html and "KeepMe" in html


def test_expired_session_redirects_to_sign_in(client, monkeypatch):
    sign_in(client, ADMIN)

    def gone(*a, **k):
        raise CloudError("unauthorized")

    monkeypatch.setattr(routes_security, "request_json", gone)
    r = client.get("/security")
    assert r.status_code == 302 and "expired=1" in r.headers["Location"]


def test_forms_carry_csrf_token_and_no_secrets(app_factory, cloud):
    c = app_factory().test_client()  # CSRF enabled
    page = c.post("/signin", data={"token": ADMIN})
    assert page.status_code == 400  # CSRF protects sign-in too
    c = app_factory(WTF_CSRF_ENABLED=False).test_client()
    sign_in(c, ADMIN)
    html = c.get("/security").get_data(as_text=True)
    assert len(re.findall('name="csrf_token"', html)) >= 3 and ADMIN not in html
