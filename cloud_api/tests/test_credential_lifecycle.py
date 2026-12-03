"""Persistent credential lifecycle and administrator security tests."""

import pytest

from cloud_api.app import create_app
from cloud_api.auth import Role
from cloud_api.config import Settings
from cloud_api.credential_repository import (
    create_employee,
    issue_credential,
)
from cloud_api.db import open_connection


@pytest.fixture
def lifecycle(database_url):
    app = create_app(
        Settings(
            database_url=database_url,
            auth_mode="database",
        )
    )

    employees = []

    def provision(role):
        with open_connection(database_url) as connection:
            employee = create_employee(connection, role)
            employee_id = str(employee["employee_id"])
            employees.append(employee_id)

            token, credential = issue_credential(connection, employee_id, 3600)
            connection.commit()

        return {
            "employee_id": employee_id,
            "credential_id": str(credential["credential_id"]),
            "token": token,
            "headers": {"Authorization": f"Bearer {token}"},
        }

    admin = provision(Role.ADMIN)
    employee = provision(Role.EMPLOYEE)
    officer = provision(Role.SECURITY_OFFICER)

    try:
        yield app.test_client(), admin, employee, officer, employees
    finally:
        with open_connection(database_url) as connection:
            for employee_id in employees:
                connection.execute(
                    "DELETE FROM employee_credentials WHERE employee_id = %s",
                    (employee_id,),
                )
                connection.execute(
                    "DELETE FROM employees WHERE employee_id = %s",
                    (employee_id,),
                )
            connection.commit()


def test_management_requires_authentication(lifecycle):
    client, *_ = lifecycle

    response = client.post(
        "/api/v1/employees",
        json={"role": "employee"},
    )

    assert response.status_code == 401


def test_non_admin_cannot_provision(lifecycle):
    client, _, employee, officer, _ = lifecycle

    for actor in (employee, officer):
        response = client.post(
            "/api/v1/employees",
            headers=actor["headers"],
            json={"role": "employee"},
        )
        assert response.status_code == 403


def test_admin_can_create_employee(lifecycle):
    client, admin, _, _, employees = lifecycle

    response = client.post(
        "/api/v1/employees",
        headers=admin["headers"],
        json={"role": "employee"},
    )

    assert response.status_code == 201

    data = response.get_json()
    employees.append(data["employee_id"])

    assert data["role"] == "employee"
    assert data["active"] is True
    assert "token" not in data
    assert "token_hash" not in data

    response = client.get(
        f"/api/v1/employees/{data['employee_id']}",
        headers=admin["headers"],
    )

    assert response.status_code == 200


def test_invalid_role_is_rejected(lifecycle):
    client, admin, *_ = lifecycle

    response = client.post(
        "/api/v1/employees",
        headers=admin["headers"],
        json={"role": "superadmin"},
    )

    assert response.status_code == 400


@pytest.mark.parametrize("ttl", [0, -1, True, "3600", 999999999])
def test_invalid_lifetime_is_rejected(lifecycle, ttl):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
        json={"ttl_seconds": ttl},
    )

    assert response.status_code == 400


def test_admin_can_issue_credential(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
        json={"ttl_seconds": 3600},
    )

    assert response.status_code == 201

    data = response.get_json()
    token = data["token"]

    assert token.startswith("swt_")
    assert "token_hash" not in data["credential"]
    assert response.headers["Cache-Control"] == "no-store"

    response = client.get(
        "/api/v1/scans",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200


def test_credential_listing_excludes_secrets(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.get(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
    )

    assert response.status_code == 200

    for item in response.get_json()["items"]:
        assert "token" not in item
        assert "token_hash" not in item

    assert employee["token"] not in response.get_data(as_text=True)


def test_role_change_is_immediately_enforced(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.patch(
        f"/api/v1/employees/{employee['employee_id']}/role",
        headers=admin["headers"],
        json={"role": "security_officer"},
    )

    assert response.status_code == 200

    response = client.post(
        "/api/v1/scans",
        headers=employee["headers"],
        json={},
    )

    assert response.status_code == 403


def test_revocation_invalidates_token(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/credentials/{employee['credential_id']}/revoke",
        headers=admin["headers"],
    )

    assert response.status_code == 200

    response = client.get(
        "/api/v1/scans",
        headers=employee["headers"],
    )

    assert response.status_code == 401


def test_rotation_invalidates_old_token(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/credentials/{employee['credential_id']}/rotate",
        headers=admin["headers"],
        json={"ttl_seconds": 3600},
    )

    assert response.status_code == 201

    new_token = response.get_json()["token"]

    assert new_token != employee["token"]

    response = client.get(
        "/api/v1/scans",
        headers=employee["headers"],
    )

    assert response.status_code == 401

    response = client.get(
        "/api/v1/scans",
        headers={"Authorization": f"Bearer {new_token}"},
    )

    assert response.status_code == 200


def test_invalid_rotation_preserves_old_token(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/credentials/{employee['credential_id']}/rotate",
        headers=admin["headers"],
        json={"ttl_seconds": 0},
    )

    assert response.status_code == 400

    response = client.get(
        "/api/v1/scans",
        headers=employee["headers"],
    )

    assert response.status_code == 200


def test_employee_cannot_revoke_own_credential(lifecycle):
    client, _, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/credentials/{employee['credential_id']}/revoke",
        headers=employee["headers"],
    )

    assert response.status_code == 403


def test_database_authentication_outage(database_url):
    app = create_app(
        Settings(
            database_url="postgresql://postgres:postgres@127.0.0.1:1/unreachable",
            auth_mode="database",
        )
    )

    response = app.test_client().get(
        "/api/v1/scans",
        headers={"Authorization": "Bearer unavailable-test-token"},
    )

    assert response.status_code == 503
    assert response.get_json()["error"] == "database_unavailable"
    assert response.headers["Cache-Control"] == "no-store"


def test_deactivation_revokes_all_credentials(lifecycle):
    client, admin, employee, *_ = lifecycle

    issued = client.post(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
        json={"ttl_seconds": 3600},
    )

    assert issued.status_code == 201
    second_token = issued.get_json()["token"]

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/deactivate",
        headers=admin["headers"],
    )

    assert response.status_code == 200

    for token in (employee["token"], second_token):
        response = client.get(
            "/api/v1/scans",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401

    response = client.get(
        f"/api/v1/employees/{employee['employee_id']}",
        headers=admin["headers"],
    )

    assert response.get_json()["active"] is False

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
        json={"ttl_seconds": 3600},
    )

    assert response.status_code == 404


def test_non_admin_cannot_deactivate_employee(lifecycle):
    client, _, employee, officer, _ = lifecycle

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/deactivate",
        headers=officer["headers"],
    )

    assert response.status_code == 403


def test_deactivated_employee_credentials_are_marked_revoked(lifecycle):
    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/deactivate",
        headers=admin["headers"],
    )

    assert response.status_code == 200

    response = client.get(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
    )

    assert response.status_code == 200
    items = response.get_json()["items"]
    assert items
    assert all(item["revoked_at"] is not None for item in items)


def test_expired_database_credential_is_rejected(lifecycle):
    import time

    client, admin, employee, *_ = lifecycle

    response = client.post(
        f"/api/v1/employees/{employee['employee_id']}/credentials",
        headers=admin["headers"],
        json={"ttl_seconds": 1},
    )

    assert response.status_code == 201
    token = response.get_json()["token"]

    time.sleep(1.2)

    response = client.get(
        "/api/v1/scans",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_database_mode_never_falls_back_to_environment(database_url):
    import uuid

    from cloud_api.auth import new_credential, parse_credentials

    token, entry = new_credential(Role.ADMIN, str(uuid.uuid4()), 3600)

    app = create_app(
        Settings(
            database_url=database_url,
            auth_mode="database",
        ),
        credentials=parse_credentials(entry),
    )

    response = app.test_client().get(
        "/api/v1/scans",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
