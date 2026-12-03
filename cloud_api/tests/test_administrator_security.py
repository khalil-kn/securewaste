"""Administrator bootstrap and lockout security tests."""

from __future__ import annotations

import uuid

import pytest
from psycopg.conninfo import make_conninfo

from cloud_api.app import create_app
from cloud_api.auth import Role, hash_token
from cloud_api.config import Settings
from cloud_api.credential_repository import (
    create_employee,
    issue_credential,
    lookup_credential,
)
from cloud_api.db import SCHEMA_PATH, open_connection
from scripts.manage_credentials import main


@pytest.fixture
def isolated_database(database_url):
    schema = "security_test_" + uuid.uuid4().hex

    with open_connection(database_url) as connection:
        connection.execute(f'CREATE SCHEMA "{schema}"')
        connection.commit()

    url = make_conninfo(
        database_url,
        options=f"-c search_path={schema}",
    )

    try:
        with open_connection(url) as connection:
            connection.execute(SCHEMA_PATH.read_text(encoding="utf-8"))
            connection.commit()

        yield url

    finally:
        with open_connection(database_url) as connection:
            connection.execute(f'DROP SCHEMA "{schema}" CASCADE')
            connection.commit()


@pytest.fixture
def sole_admin(isolated_database):
    with open_connection(isolated_database) as connection:
        employee = create_employee(connection, Role.ADMIN)
        employee_id = str(employee["employee_id"])

        token, credential = issue_credential(connection, employee_id, 3600)

        connection.commit()

    app = create_app(
        Settings(
            database_url=isolated_database,
            auth_mode="database",
        )
    )

    return (
        app.test_client(),
        employee_id,
        str(credential["credential_id"]),
        token,
    )


@pytest.mark.parametrize(
    "operation",
    ["revoke", "demote", "deactivate"],
)
def test_last_administrator_is_protected(sole_admin, operation):
    client, employee_id, credential_id, token = sole_admin
    headers = {"Authorization": f"Bearer {token}"}

    if operation == "revoke":
        response = client.post(
            f"/api/v1/credentials/{credential_id}/revoke",
            headers=headers,
        )

    elif operation == "demote":
        response = client.patch(
            f"/api/v1/employees/{employee_id}/role",
            headers=headers,
            json={"role": "employee"},
        )

    else:
        response = client.post(
            f"/api/v1/employees/{employee_id}/deactivate",
            headers=headers,
        )

    assert response.status_code == 409
    assert response.get_json()["error"] == "administrator_lockout"

    response = client.get(
        f"/api/v1/employees/{employee_id}",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.get_json()["active"] is True
    assert response.get_json()["role"] == "admin"


def test_bootstrap_requires_confirmation(isolated_database, monkeypatch):
    monkeypatch.setenv("CLOUD_DATABASE_URL", isolated_database)

    monkeypatch.setattr("sys.argv", ["manage_credentials", "bootstrap"])

    assert main() == 1

    with open_connection(isolated_database) as connection:
        row = connection.execute("SELECT COUNT(*) AS total FROM employees").fetchone()

        assert row["total"] == 0


def test_bootstrap_creates_only_one_administrator(isolated_database, monkeypatch, capsys):
    monkeypatch.setenv("CLOUD_DATABASE_URL", isolated_database)

    monkeypatch.setattr("sys.stdout.isatty", lambda: True)

    monkeypatch.setattr(
        "sys.argv",
        [
            "manage_credentials",
            "bootstrap",
            "--ttl-seconds",
            "3600",
            "--confirm-bootstrap",
        ],
    )

    assert main() == 0

    output = capsys.readouterr().out

    tokens = [line for line in output.splitlines() if line.startswith("swt_")]

    assert len(tokens) == 1

    with open_connection(isolated_database) as connection:
        row = lookup_credential(connection, hash_token(tokens[0]))

        assert row is not None
        assert row["role"] == "admin"

    assert main() == 1

    output = capsys.readouterr().out

    assert "bootstrap refused" in output
    assert "swt_" not in output

    with open_connection(isolated_database) as connection:
        row = connection.execute("SELECT COUNT(*) AS total FROM employees").fetchone()

        assert row["total"] == 1
