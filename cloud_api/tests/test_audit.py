from __future__ import annotations

from datetime import UTC
from uuid import UUID, uuid4

import pytest
from psycopg import OperationalError
from psycopg.conninfo import make_conninfo

from cloud_api.app import create_app
from cloud_api.auth import Role
from cloud_api.config import Settings
from cloud_api.credential_repository import (
    create_employee,
    issue_credential,
)
from cloud_api.db import SCHEMA_PATH, open_connection

AUDIT_URL = "/api/v1/audit/events"

ALLOWED_FIELDS = {
    "audit_id",
    "occurred_at",
    "actor_id",
    "action",
    "outcome",
    "correlation_id",
}


@pytest.fixture
def audit_system(database_url):
    schema = "audit_test_" + uuid4().hex

    with open_connection(database_url) as connection:
        connection.execute(f'CREATE SCHEMA "{schema}"')
        connection.commit()

    url = make_conninfo(
        database_url,
        options=f"-c search_path={schema}",
    )

    try:
        tokens = {}
        identities = {}

        with open_connection(url) as connection:
            connection.execute(SCHEMA_PATH.read_text(encoding="utf-8"))

            for role in Role:
                employee = create_employee(connection, role)
                employee_id = str(employee["employee_id"])

                token, _ = issue_credential(
                    connection,
                    employee_id,
                    3600,
                )

                tokens[role] = token
                identities[role] = employee_id

            connection.commit()

        app = create_app(
            Settings(
                database_url=url,
                auth_mode="database",
            )
        )

        yield app.test_client(), url, tokens, identities

    finally:
        with open_connection(database_url) as connection:
            connection.execute(f'DROP SCHEMA "{schema}" CASCADE')
            connection.commit()


def headers(tokens, role):
    return {"Authorization": f"Bearer {tokens[role]}"}


def events_for(url, correlation):
    with open_connection(url) as connection:
        return connection.execute(
            """
            SELECT *
            FROM security_audit_events
            WHERE correlation_id = %s
            """,
            (correlation,),
        ).fetchall()


def test_audit_role_isolation(audit_system):
    client, _, tokens, _ = audit_system

    assert client.get(AUDIT_URL).status_code == 401

    for role in (Role.EMPLOYEE, Role.ADMIN):
        response = client.get(
            AUDIT_URL,
            headers=headers(tokens, role),
        )
        assert response.status_code == 403

    response = client.get(
        AUDIT_URL,
        headers=headers(tokens, Role.SECURITY_OFFICER),
    )

    assert response.status_code == 200


def test_authentication_failure_is_anonymous(audit_system):
    client, url, _, _ = audit_system

    response = client.get(
        AUDIT_URL,
        headers={"Authorization": "Bearer synthetic-invalid"},
    )

    assert response.status_code == 401

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert len(rows) == 2

    assert all(row["actor_id"] is None for row in rows)

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "failure"),
        ("audit.read", "denied"),
    }


def test_correlation_is_server_generated(audit_system):
    client, url, tokens, identities = audit_system

    supplied = str(uuid4())

    response = client.get(
        AUDIT_URL,
        headers={
            **headers(tokens, Role.SECURITY_OFFICER),
            "X-Correlation-ID": supplied,
        },
    )

    assert response.status_code == 200

    actual = response.headers["X-Correlation-ID"]

    UUID(actual)

    assert actual != supplied

    rows = events_for(url, actual)

    assert len(rows) == 2

    assert all(str(row["actor_id"]) == identities[Role.SECURITY_OFFICER] for row in rows)

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("audit.read", "success"),
    }


def test_administrative_operation_is_audited(audit_system):
    client, url, tokens, identities = audit_system

    response = client.post(
        "/api/v1/employees",
        headers=headers(tokens, Role.ADMIN),
        json={"role": "employee"},
    )

    assert response.status_code == 201

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert len(rows) == 2

    assert all(str(row["actor_id"]) == identities[Role.ADMIN] for row in rows)

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("employee.create", "success"),
    }


def test_authorization_denial_is_audited(audit_system):
    client, url, tokens, identities = audit_system

    response = client.post(
        "/api/v1/employees",
        headers=headers(tokens, Role.EMPLOYEE),
        json={"role": "admin"},
    )

    assert response.status_code == 403

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert len(rows) == 2

    assert all(str(row["actor_id"]) == identities[Role.EMPLOYEE] for row in rows)

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("employee.create", "denied"),
    }


def test_audit_privacy(audit_system):
    client, url, tokens, _ = audit_system

    marker = "SYNTHETIC_PRIVATE_DOCUMENT_CONTENT"

    response = client.post(
        "/api/v1/scans",
        headers=headers(tokens, Role.EMPLOYEE),
        json={
            "raw_document": marker,
            "password": marker,
            "filename": marker,
        },
    )

    assert response.status_code == 400

    response = client.get(
        AUDIT_URL,
        headers=headers(tokens, Role.SECURITY_OFFICER),
    )

    assert response.status_code == 200

    body = response.get_data(as_text=True)

    assert marker not in body

    for token in tokens.values():
        assert token not in body

    for item in response.get_json()["items"]:
        assert set(item) == ALLOWED_FIELDS

    with open_connection(url) as connection:
        rows = connection.execute("SELECT * FROM security_audit_events").fetchall()

    assert marker not in str(rows)

    for token in tokens.values():
        assert token not in str(rows)


@pytest.mark.parametrize(
    "query",
    [
        "?limit=0",
        "?limit=101",
        "?limit=-1",
        "?limit=abc",
        "?offset=-1",
        "?offset=10001",
        "?limit=5&limit=10",
        "?unknown=value",
    ],
)
def test_invalid_pagination(audit_system, query):
    client, _, tokens, _ = audit_system

    response = client.get(
        AUDIT_URL + query,
        headers=headers(tokens, Role.SECURITY_OFFICER),
    )

    assert response.status_code == 400


def test_read_only_audit_api(audit_system):
    client, _, tokens, _ = audit_system

    officer = headers(tokens, Role.SECURITY_OFFICER)

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = client.open(
            AUDIT_URL,
            method=method,
            headers=officer,
        )

        assert response.status_code == 405


def test_admin_change_rolls_back_if_audit_fails(
    audit_system,
    monkeypatch,
):
    from cloud_api import audit

    client, url, tokens, _ = audit_system

    original = audit.insert_audit_event

    def failing_insert(connection, **kwargs):
        if kwargs["action"].value == "employee.create" and kwargs["outcome"].value == "success":
            raise OperationalError("synthetic audit failure")

        return original(connection, **kwargs)

    monkeypatch.setattr(
        audit,
        "insert_audit_event",
        failing_insert,
    )

    with open_connection(url) as connection:
        before = connection.execute("SELECT COUNT(*) AS total FROM employees").fetchone()["total"]

    response = client.post(
        "/api/v1/employees",
        headers=headers(tokens, Role.ADMIN),
        json={"role": "employee"},
    )

    assert response.status_code == 503

    with open_connection(url) as connection:
        after = connection.execute("SELECT COUNT(*) AS total FROM employees").fetchone()["total"]

    assert before == after

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("employee.create", "failure"),
    }


def test_scan_rolls_back_if_audit_fails(
    audit_system,
    monkeypatch,
):
    from datetime import datetime

    from cloud_api import audit

    client, url, tokens, _ = audit_system

    original = audit.insert_audit_event

    def failing_insert(connection, **kwargs):
        if kwargs["action"].value == "scan.sync" and kwargs["outcome"].value == "success":
            raise OperationalError("synthetic audit failure")

        return original(connection, **kwargs)

    monkeypatch.setattr(
        audit,
        "insert_audit_event",
        failing_insert,
    )

    event_id = str(uuid4())

    payload = {
        "event_id": event_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "classification": "Confidential",
        "risk": "High",
        "counts": {
            "email": 2,
            "phone": 1,
            "keyword": 3,
        },
    }

    response = client.post(
        "/api/v1/scans",
        headers=headers(tokens, Role.EMPLOYEE),
        json=payload,
    )

    assert response.status_code == 503

    with open_connection(url) as connection:
        row = connection.execute(
            "SELECT event_id FROM scan_events WHERE event_id = %s",
            (event_id,),
        ).fetchone()

    assert row is None

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert len(rows) == 2

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("scan.sync", "failure"),
    }

    monkeypatch.setattr(
        audit,
        "insert_audit_event",
        original,
    )

    response = client.post(
        "/api/v1/scans",
        headers=headers(tokens, Role.EMPLOYEE),
        json=payload,
    )

    assert response.status_code == 201

    rows = events_for(
        url,
        response.headers["X-Correlation-ID"],
    )

    assert len(rows) == 2

    assert {(row["action"], row["outcome"]) for row in rows} == {
        ("authentication", "success"),
        ("scan.sync", "success"),
    }


def test_cursor_pagination_is_stable(audit_system):
    client, _, tokens, _ = audit_system

    officer = headers(tokens, Role.SECURITY_OFFICER)

    for _ in range(5):
        assert client.get(AUDIT_URL, headers=officer).status_code == 200

    first = client.get(
        AUDIT_URL + "?limit=3",
        headers=officer,
    )

    assert first.status_code == 200

    data = first.get_json()

    first_ids = {item["audit_id"] for item in data["items"]}

    cursor = data["pagination"]["next_before"]

    assert cursor is not None

    second = client.get(
        AUDIT_URL + f"?limit=3&before={cursor}",
        headers=officer,
    )

    assert second.status_code == 200

    second_ids = {item["audit_id"] for item in second.get_json()["items"]}

    assert len(second_ids) == 3
    assert first_ids.isdisjoint(second_ids)


@pytest.mark.parametrize(
    "query",
    [
        "?before=invalid",
        "?before=",
        "?before=00000000-0000-0000-0000-000000000000",
        "?before=invalid&offset=0",
    ],
)
def test_invalid_audit_cursor(audit_system, query):
    client, _, tokens, _ = audit_system

    response = client.get(
        AUDIT_URL + query,
        headers=headers(tokens, Role.SECURITY_OFFICER),
    )

    assert response.status_code == 400
