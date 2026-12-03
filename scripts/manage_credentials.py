"""Operator-only migration and initial administrator enrollment."""

from __future__ import annotations

import argparse
import os
import sys

from psycopg import Error

from cloud_api.auth import (
    DEFAULT_MAX_TTL_SECONDS,
    AuthConfigError,
    Role,
    credentials_from_env,
)
from cloud_api.credential_repository import (
    create_employee,
    issue_credential,
    lock_credential_management,
    migrate_environment_credentials,
)
from cloud_api.db import open_connection


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage persistent cloud authentication")

    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("migrate")

    bootstrap = commands.add_parser("bootstrap")
    bootstrap.add_argument("--ttl-seconds", type=int, default=86400)
    bootstrap.add_argument("--confirm-bootstrap", action="store_true")

    args = parser.parse_args()

    database_url = os.getenv("CLOUD_DATABASE_URL", "").strip()

    if not database_url:
        print("CLOUD_DATABASE_URL is required", file=sys.stderr)
        return 1

    try:
        if args.command == "migrate":
            credentials = credentials_from_env()

            with open_connection(database_url) as connection:
                result = migrate_environment_credentials(connection, credentials)
                connection.commit()

            print("Migration completed")
            for key, value in result.items():
                print(f"{key}: {value}")

            return 0

        if not args.confirm_bootstrap:
            print("Bootstrap requires explicit confirmation")
            return 1

        maximum = min(
            DEFAULT_MAX_TTL_SECONDS,
            int(
                os.getenv(
                    "CLOUD_API_MAX_TOKEN_TTL_SECONDS",
                    str(DEFAULT_MAX_TTL_SECONDS),
                )
            ),
        )

        if not 1 <= args.ttl_seconds <= maximum:
            print("Invalid credential lifetime")
            return 1

        if not sys.stdout.isatty():
            print(
                "Bootstrap requires an interactive terminal",
                file=sys.stderr,
            )
            return 1

        with open_connection(database_url) as connection:
            lock_credential_management(connection)

            existing = connection.execute(
                """
                SELECT EXISTS (
                    SELECT 1 FROM employees
                    WHERE role = 'admin'
                ) AS present
                """
            ).fetchone()

            if existing["present"]:
                print("Administrator already exists; bootstrap refused")
                return 1

            employee = create_employee(connection, Role.ADMIN)

            token, credential = issue_credential(
                connection,
                str(employee["employee_id"]),
                args.ttl_seconds,
            )

            connection.commit()

        print("Initial administrator created")
        print(f"Employee ID: {employee['employee_id']}")
        print(f"Credential ID: {credential['credential_id']}")
        print(f"Expires: {credential['expires_at']}")
        print("Save this token securely. It will not be shown again.")
        print(token)

        return 0

    except (AuthConfigError, ValueError, Error):
        print(
            "Operation failed; no credential details disclosed",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
