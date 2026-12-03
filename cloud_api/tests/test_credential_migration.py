"""Security regression tests for legacy credential migration."""

from __future__ import annotations

import uuid

import pytest

from cloud_api.auth import Role, hash_token, new_credential, parse_credentials
from cloud_api.credential_repository import (
    change_role,
    deactivate_employee,
    get_employee,
    lookup_credential,
    migrate_environment_credentials,
    revoke_credential,
)
from cloud_api.db import open_connection


@pytest.fixture
def migration_connection(database_url):
    with open_connection(database_url) as connection:
        try:
            yield connection
        finally:
            connection.rollback()


def legacy_credential(role=Role.EMPLOYEE, employee_id=None):
    employee_id = employee_id or str(uuid.uuid4())
    token, entry = new_credential(role, employee_id, 3600)
    return employee_id, token, parse_credentials(entry)


def test_migration_preserves_identity_and_token(migration_connection):
    connection = migration_connection
    employee_id, token, credentials = legacy_credential()

    result = migrate_environment_credentials(connection, credentials)

    assert result["imported"] == 1
    assert result["created_employees"] == 1

    row = lookup_credential(connection, hash_token(token))

    assert row is not None
    assert str(row["employee_id"]) == employee_id
    assert row["role"] == "employee"


def test_migration_is_idempotent(migration_connection):
    connection = migration_connection
    _, _, credentials = legacy_credential()

    migrate_environment_credentials(connection, credentials)
    result = migrate_environment_credentials(connection, credentials)

    assert result["imported"] == 0
    assert result["skipped"] == 1
    assert result["created_employees"] == 0


def test_migration_cannot_restore_revoked_credentials(migration_connection):
    connection = migration_connection
    _, token, credentials = legacy_credential()

    migrate_environment_credentials(connection, credentials)

    row = lookup_credential(connection, hash_token(token))
    assert row is not None

    revoke_credential(connection, str(row["credential_id"]))

    migrate_environment_credentials(connection, credentials)

    assert lookup_credential(connection, hash_token(token)) is None


def test_migration_cannot_overwrite_role(migration_connection):
    connection = migration_connection
    employee_id, _, credentials = legacy_credential()

    migrate_environment_credentials(connection, credentials)

    change_role(connection, employee_id, Role.SECURITY_OFFICER)

    _, new_token, new_credentials = legacy_credential(Role.EMPLOYEE, employee_id)

    result = migrate_environment_credentials(connection, new_credentials)

    assert result["imported"] == 0
    assert get_employee(connection, employee_id)["role"] == "security_officer"
    assert lookup_credential(connection, hash_token(new_token)) is None


def test_migration_cannot_reactivate_employee(migration_connection):
    connection = migration_connection
    employee_id, _, credentials = legacy_credential()

    migrate_environment_credentials(connection, credentials)
    deactivate_employee(connection, employee_id)

    _, token, new_credentials = legacy_credential(Role.EMPLOYEE, employee_id)

    result = migrate_environment_credentials(connection, new_credentials)

    assert result["imported"] == 0
    assert get_employee(connection, employee_id)["active"] is False
    assert lookup_credential(connection, hash_token(token)) is None


def test_migration_rejects_conflicting_roles(migration_connection):
    connection = migration_connection
    employee_id = str(uuid.uuid4())

    _, _, first = legacy_credential(Role.EMPLOYEE, employee_id)
    _, _, second = legacy_credential(Role.ADMIN, employee_id)

    with pytest.raises(ValueError, match="conflicting"):
        migrate_environment_credentials(connection, {**first, **second})

    assert get_employee(connection, employee_id) is None


def test_migration_preserves_expiration(migration_connection):
    connection = migration_connection
    _, token, credentials = legacy_credential()

    migrate_environment_credentials(connection, credentials)

    expected = credentials[hash_token(token)].expires_at

    row = connection.execute(
        """
        SELECT expires_at
        FROM employee_credentials
        WHERE token_hash = %s
        """,
        (hash_token(token),),
    ).fetchone()

    assert int(row["expires_at"].timestamp()) == expected


def test_concurrent_rotation_allows_only_one_replacement(database_url):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from cloud_api.credential_repository import (
        create_employee,
        issue_credential,
        lock_credential_management,
        rotate_credential,
    )

    with open_connection(database_url) as connection:
        employee = create_employee(connection, Role.EMPLOYEE)
        employee_id = str(employee["employee_id"])

        old_token, credential = issue_credential(connection, employee_id, 3600)

        credential_id = str(credential["credential_id"])
        connection.commit()

    barrier = Barrier(2)

    def attempt_rotation():
        barrier.wait(timeout=10)

        with open_connection(database_url) as connection:
            lock_credential_management(connection)

            try:
                token, _ = rotate_credential(connection, credential_id, 3600)
                connection.commit()
                return token
            except ValueError:
                connection.rollback()
                return None

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(attempt_rotation)
            second = executor.submit(attempt_rotation)

            results = [
                first.result(timeout=20),
                second.result(timeout=20),
            ]

        successful = [token for token in results if token is not None]

        assert len(successful) == 1

        with open_connection(database_url) as connection:
            assert lookup_credential(connection, hash_token(old_token)) is None

            assert lookup_credential(connection, hash_token(successful[0])) is not None

            row = connection.execute(
                """
                SELECT COUNT(*) AS total
                FROM employee_credentials
                WHERE employee_id = %s
                  AND revoked_at IS NULL
                  AND expires_at > clock_timestamp()
                """,
                (employee_id,),
            ).fetchone()

            assert row["total"] == 1

    finally:
        with open_connection(database_url) as connection:
            connection.execute(
                "DELETE FROM employee_credentials WHERE employee_id = %s",
                (employee_id,),
            )

            connection.execute(
                "DELETE FROM employees WHERE employee_id = %s",
                (employee_id,),
            )

            connection.commit()
