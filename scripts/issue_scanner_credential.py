"""Usage: CLOUD_DATABASE_URL=... SCANNER_TOKEN_OUT=/path \
    python -m scripts.issue_scanner_credential [--ttl-days 30] [--role employee]

Create a least-privilege `employee` credential for the local scanner app and write its
plaintext token to SCANNER_TOKEN_OUT.

Only the SHA-256 hash of the token is stored in employee_credentials, so the plaintext
exists exactly once: in the file named by SCANNER_TOKEN_OUT, created with mode 0600. That
file lives under the git-ignored instance/ directory and is what the scanner container
reads, so a token can be provisioned without ever being printed to a terminal or a log.

Creating an employee and issuing its credential are administrative operations, so this
helper talks to the database directly and is therefore only ever run from
scripts/setup.sh, which has already authenticated the operator by bootstrapping the
administrator. It is intentionally not an HTTP service.
"""

import argparse
import os
import sys

from cloud_api.credential_repository import create_employee, issue_credential
from cloud_api.db import open_connection


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ttl-days", type=int, default=30)
    parser.add_argument("--role", default="employee")
    parser.add_argument("--out", default=os.environ.get("SCANNER_TOKEN_OUT"))
    args = parser.parse_args()

    database_url = os.environ.get("CLOUD_DATABASE_URL")
    if not database_url:
        print("CLOUD_DATABASE_URL is required", file=sys.stderr)
        return 1

    if not args.out:
        print(
            "SCANNER_TOKEN_OUT (or --out) is required; the plaintext token is never re-readable",
            file=sys.stderr,
        )
        return 1

    ttl_seconds = args.ttl_days * 86400
    if ttl_seconds <= 0:
        print("invalid credential lifetime", file=sys.stderr)
        return 1

    with open_connection(database_url) as connection:
        employee = create_employee(connection, args.role)
        token, _credential = issue_credential(connection, employee["employee_id"], ttl_seconds)
        connection.commit()

    # 0600 because this file holds a live bearer token.
    descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(token)

    print(f"{args.role} credential issued; written to {args.out}")
    print(f"employee_id={employee['employee_id']} ttl_days={args.ttl_days}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
