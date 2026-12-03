"""Persistent versioned security policies."""

from __future__ import annotations

from psycopg.types.json import Jsonb

from securewaste.core.security_policy import (
    SCHEMA_VERSION,
    default_policy,
    validate_policy,
)


class PolicyConflict(Exception):
    """The submitted base version is no longer current."""


def get_current_policy(connection):
    row = connection.execute(
        """
        SELECT version, schema_version, policy
        FROM security_policies
        ORDER BY version DESC
        LIMIT 1
        """
    ).fetchone()

    if row is None:
        return {
            "version": 0,
            "schema_version": SCHEMA_VERSION,
            "policy": default_policy(),
        }

    return {
        "version": row["version"],
        "schema_version": row["schema_version"],
        "policy": validate_policy(row["policy"]),
    }


def publish_policy(connection, *, payload, actor_id, expected_version):
    policy = validate_policy(payload)

    if type(expected_version) is not int or expected_version < 0:
        raise ValueError("invalid_policy_version")

    connection.execute("SELECT pg_advisory_xact_lock(734035)")

    current = get_current_policy(connection)

    if current["version"] != expected_version:
        raise PolicyConflict("policy_version_conflict")

    version = current["version"] + 1

    connection.execute(
        """
        INSERT INTO security_policies
            (version, schema_version, policy, created_by)
        VALUES (%s, %s, %s, %s)
        """,
        (version, SCHEMA_VERSION, Jsonb(policy), actor_id),
    )

    return {
        "version": version,
        "schema_version": SCHEMA_VERSION,
        "policy": policy,
    }
