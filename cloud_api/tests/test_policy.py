from uuid import uuid4

import pytest
from psycopg.conninfo import make_conninfo

from cloud_api.app import create_app
from cloud_api.auth import Role
from cloud_api.config import Settings
from cloud_api.credential_repository import create_employee, issue_credential
from cloud_api.db import SCHEMA_PATH, open_connection
from securewaste.core.security_policy import default_policy


@pytest.fixture
def policy_system(database_url):
    schema = "policy_test_" + uuid4().hex

    with open_connection(database_url) as conn:
        conn.execute(f'CREATE SCHEMA "{schema}"')
        conn.commit()

    url = make_conninfo(
        database_url,
        options=f"-c search_path={schema}",
    )

    try:
        tokens = {}

        with open_connection(url) as conn:
            conn.execute(SCHEMA_PATH.read_text(encoding="utf-8"))

            for role in Role:
                employee = create_employee(conn, role)
                token, _ = issue_credential(
                    conn,
                    str(employee["employee_id"]),
                    3600,
                )
                tokens[role] = token

            conn.commit()

        app = create_app(Settings(database_url=url, auth_mode="database"))

        yield app.test_client(), url, tokens

    finally:
        with open_connection(database_url) as conn:
            conn.execute(f'DROP SCHEMA "{schema}" CASCADE')
            conn.commit()


def headers(tokens, role):
    return {"Authorization": f"Bearer {tokens[role]}"}


def test_anonymous_policy_access_denied(policy_system):
    client, _, _ = policy_system

    assert client.get("/api/v1/policy").status_code == 401


@pytest.mark.parametrize("role", list(Role))
def test_authenticated_policy_read(policy_system, role):
    client, _, tokens = policy_system

    response = client.get(
        "/api/v1/policy",
        headers=headers(tokens, role),
    )

    assert response.status_code == 200
    assert response.json["version"] == 0


@pytest.mark.parametrize(
    "role",
    [Role.EMPLOYEE, Role.SECURITY_OFFICER],
)
def test_unauthorized_policy_update(policy_system, role):
    client, _, tokens = policy_system

    response = client.put(
        "/api/v1/policy",
        headers=headers(tokens, role),
        json={
            "expected_version": 0,
            "policy": default_policy(),
        },
    )

    assert response.status_code == 403


def test_publish_and_read_policy(policy_system):
    client, url, tokens = policy_system
    policy = default_policy(["restricted"])

    response = client.put(
        "/api/v1/policy",
        headers=headers(tokens, Role.ADMIN),
        json={"expected_version": 0, "policy": policy},
    )

    assert response.status_code == 200
    assert response.json["version"] == 1

    result = client.get(
        "/api/v1/policy",
        headers=headers(tokens, Role.EMPLOYEE),
    )

    assert result.json["policy"] == policy

    with open_connection(url) as conn:
        rows = conn.execute("SELECT version FROM security_policies").fetchall()

    assert [row["version"] for row in rows] == [1]


def test_stale_update_rejected(policy_system):
    client, _, tokens = policy_system

    payload = {
        "expected_version": 0,
        "policy": default_policy(),
    }

    auth = headers(tokens, Role.ADMIN)

    assert client.put("/api/v1/policy", headers=auth, json=payload).status_code == 200

    assert client.put("/api/v1/policy", headers=auth, json=payload).status_code == 409


def test_invalid_policy_rejected(policy_system):
    client, url, tokens = policy_system

    policy = default_policy()
    policy["risk_threshold"] = 0

    response = client.put(
        "/api/v1/policy",
        headers=headers(tokens, Role.ADMIN),
        json={"expected_version": 0, "policy": policy},
    )

    assert response.status_code == 400

    with open_connection(url) as conn:
        row = conn.execute("SELECT COUNT(*) AS total FROM security_policies").fetchone()

    assert row["total"] == 0


def test_policy_audit_events(policy_system):
    client, url, tokens = policy_system

    payload = {
        "expected_version": 0,
        "policy": default_policy(),
    }

    assert (
        client.put(
            "/api/v1/policy",
            headers=headers(tokens, Role.ADMIN),
            json=payload,
        ).status_code
        == 200
    )

    assert (
        client.put(
            "/api/v1/policy",
            headers=headers(tokens, Role.EMPLOYEE),
            json=payload,
        ).status_code
        == 403
    )

    assert (
        client.put(
            "/api/v1/policy",
            headers=headers(tokens, Role.ADMIN),
            json=payload,
        ).status_code
        == 409
    )

    with open_connection(url) as conn:
        rows = conn.execute(
            "SELECT outcome FROM security_audit_events WHERE action = %s",
            ("policy.update",),
        ).fetchall()

    assert {row["outcome"] for row in rows} == {"success", "denied", "failure"}
