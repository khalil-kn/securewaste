"""Persistent employee identities and hashed credentials (SCRUM-34)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from cloud_api.auth import (
    DEFAULT_MAX_TTL_SECONDS,
    Role,
    hash_token,
    new_credential,
)


def create_employee(connection, role: Role | str) -> dict[str, Any]:
    """Create a persistent employee identity."""
    role = Role(role)
    return connection.execute(
        """
        INSERT INTO employees (employee_id, role)
        VALUES (%s, %s)
        RETURNING employee_id, role, active, created_at, updated_at
        """,
        (uuid.uuid4(), role.value),
    ).fetchone()


def get_employee(connection, employee_id: str) -> dict[str, Any] | None:
    """Retrieve an employee without credential material."""
    return connection.execute(
        """
        SELECT employee_id, role, active, created_at, updated_at
        FROM employees
        WHERE employee_id = %s
        """,
        (employee_id,),
    ).fetchone()


def issue_credential(
    connection,
    employee_id: str,
    ttl_seconds: int,
) -> tuple[str, dict[str, Any]]:
    """Issue a token once and persist only its hash."""
    if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= DEFAULT_MAX_TTL_SECONDS):
        raise ValueError("invalid credential lifetime")

    employee = connection.execute(
        """
        SELECT employee_id, role, active
        FROM employees
        WHERE employee_id = %s
        FOR UPDATE
        """,
        (employee_id,),
    ).fetchone()

    if employee is None or not employee["active"]:
        raise ValueError("employee is unavailable")

    now = connection.execute("SELECT clock_timestamp() AS ts").fetchone()["ts"]
    expires_at = now + timedelta(seconds=ttl_seconds)

    token, _ = new_credential(
        employee["role"],
        str(employee["employee_id"]),
        ttl_seconds,
    )

    row = connection.execute(
        """
        INSERT INTO employee_credentials (
            credential_id, employee_id, token_hash,
            created_at, expires_at
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING credential_id, employee_id, created_at,
                  expires_at, revoked_at
        """,
        (
            uuid.uuid4(),
            employee_id,
            hash_token(token),
            now,
            expires_at,
        ),
    ).fetchone()

    return token, row


def lookup_credential(
    connection,
    token_hash: str,
) -> dict[str, Any] | None:
    """Resolve only active, unexpired and unrevoked credentials."""
    return connection.execute(
        """
        SELECT e.employee_id, e.role, c.credential_id
        FROM employee_credentials AS c
        JOIN employees AS e
            ON e.employee_id = c.employee_id
        WHERE c.token_hash = %s
          AND c.revoked_at IS NULL
          AND c.expires_at > clock_timestamp()
          AND e.active = TRUE
        """,
        (token_hash,),
    ).fetchone()


def change_role(
    connection,
    employee_id: str,
    role: Role | str,
) -> dict[str, Any] | None:
    """Update the employee's current role."""
    role = Role(role)
    return connection.execute(
        """
        UPDATE employees
        SET role = %s, updated_at = clock_timestamp()
        WHERE employee_id = %s
        RETURNING employee_id, role, active, created_at, updated_at
        """,
        (role.value, employee_id),
    ).fetchone()


def revoke_credential(
    connection,
    credential_id: str,
) -> bool:
    """Revoke an individual credential."""
    result = connection.execute(
        """
        UPDATE employee_credentials
        SET revoked_at = clock_timestamp()
        WHERE credential_id = %s
          AND revoked_at IS NULL
        """,
        (credential_id,),
    )
    return result.rowcount == 1


def list_credentials(
    connection,
    employee_id: str,
) -> list[dict[str, Any]]:
    """List credential metadata without hashes or plaintext tokens."""
    return connection.execute(
        """
        SELECT credential_id, employee_id, created_at,
               expires_at, revoked_at
        FROM employee_credentials
        WHERE employee_id = %s
        ORDER BY created_at DESC, credential_id DESC
        """,
        (employee_id,),
    ).fetchall()


def get_credential(connection, credential_id: str) -> dict[str, Any] | None:
    """Retrieve credential metadata without exposing its hash."""
    return connection.execute(
        """
        SELECT credential_id, employee_id, created_at,
               expires_at, revoked_at
        FROM employee_credentials
        WHERE credential_id = %s
        """,
        (credential_id,),
    ).fetchone()


def lock_credential_management(connection) -> None:
    """Serialize credential management transactions."""
    connection.execute("SELECT pg_advisory_xact_lock(734034)")


def has_usable_admin(connection) -> bool:
    """Check whether at least one administrator can authenticate."""
    row = connection.execute(
        """
        SELECT EXISTS (
            SELECT 1
            FROM employees AS e
            JOIN employee_credentials AS c
                ON c.employee_id = e.employee_id
            WHERE e.role = 'admin'
              AND e.active = TRUE
              AND c.revoked_at IS NULL
              AND c.expires_at > clock_timestamp()
        ) AS available
        """
    ).fetchone()

    return row["available"]


def rotate_credential(
    connection,
    credential_id: str,
    ttl_seconds: int,
) -> tuple[str, dict[str, Any]]:
    """Replace a credential within the caller's transaction."""
    old = connection.execute(
        """
        SELECT credential_id, employee_id
        FROM employee_credentials
        WHERE credential_id = %s
          AND revoked_at IS NULL
          AND expires_at > clock_timestamp()
        FOR UPDATE
        """,
        (credential_id,),
    ).fetchone()

    if old is None:
        raise ValueError("credential is unavailable")

    token, credential = issue_credential(
        connection,
        str(old["employee_id"]),
        ttl_seconds,
    )

    if not revoke_credential(connection, credential_id):
        raise RuntimeError("credential rotation failed")

    return token, credential


def deactivate_employee(connection, employee_id: str) -> bool:
    """Disable an employee and revoke all their credentials."""
    result = connection.execute(
        """
        UPDATE employees
        SET active = FALSE,
            updated_at = clock_timestamp()
        WHERE employee_id = %s
          AND active = TRUE
        """,
        (employee_id,),
    )

    if result.rowcount != 1:
        return False

    connection.execute(
        """
        UPDATE employee_credentials
        SET revoked_at = clock_timestamp()
        WHERE employee_id = %s
          AND revoked_at IS NULL
        """,
        (employee_id,),
    )

    return True


def migrate_environment_credentials(connection, credentials) -> dict[str, int]:
    """Import legacy hashed credentials without restoring revoked access."""
    from datetime import UTC, datetime

    lock_credential_management(connection)

    imported = 0
    skipped = 0
    created_employees = 0

    roles = {}

    for credential in credentials.values():
        previous = roles.setdefault(credential.employee_id, credential.role)

        if previous != credential.role:
            raise ValueError("conflicting legacy employee roles")

    for credential in credentials.values():
        existing = connection.execute(
            """
            SELECT employee_id
            FROM employee_credentials
            WHERE token_hash = %s
            """,
            (credential.token_hash,),
        ).fetchone()

        if existing is not None:
            if str(existing["employee_id"]) != credential.employee_id:
                raise ValueError("credential ownership conflict")

            skipped += 1
            continue

        employee = get_employee(connection, credential.employee_id)

        if employee is None:
            connection.execute(
                """
                INSERT INTO employees (employee_id, role)
                VALUES (%s, %s)
                """,
                (credential.employee_id, credential.role.value),
            )
            created_employees += 1

        elif not employee["active"] or employee["role"] != credential.role.value:
            skipped += 1
            continue

        now = connection.execute("SELECT clock_timestamp() AS ts").fetchone()["ts"]

        expiry = datetime.fromtimestamp(credential.expires_at, tz=UTC)

        if expiry <= now:
            skipped += 1
            continue

        connection.execute(
            """
            INSERT INTO employee_credentials (
                credential_id, employee_id, token_hash,
                created_at, expires_at
            )
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                uuid.uuid4(),
                credential.employee_id,
                credential.token_hash,
                now,
                expiry,
            ),
        )

        imported += 1

    return {
        "imported": imported,
        "skipped": skipped,
        "created_employees": created_employees,
    }
