# ADR-0013: Single-host containerised deployment behind a local reverse proxy

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-04 |
| Deciders | Khalil, Jawed, Yosr and integration QA |

## Context

The ticket asks for a reproducible deployment: a local scanner, the cloud metadata API, a
PostgreSQL database, HTTPS, key provisioning, backups and a rollback path, all on a single
operator workstation with free and open-source tooling.

Environment found on the target machine: no Docker build daemon but rootless Podman 6.2.1 and
`podman-compose` 1.6.0, no system `psql`/`pg_dump`, and a GCC 16 toolchain that cannot build
numpy 2.2.6 from source. CI already runs PostgreSQL 16 as a service container.

Constraints already in force:

- `requires-python = ">=3.12"` and CI pins Python 3.12. Any image must run 3.12.
- `psycopg` is absent from `requirements.txt` (it is only in `requirements-dev.txt`), while
  eleven `cloud_api` modules import it. The local scanner never needs it.
- PostgreSQL is reachable only from the operator's machine: the deployment is a demo, not an
  internet-facing service (ADR-0002, ADR-0010).
- No credential may ever be committed, and the API's own bootstrap prints the token exactly
  once and refuses a non-interactive terminal.
- `securewaste/web/cloud_client.py` refuses plain HTTP to any non-localhost host, so TLS must
  be terminated somewhere the client trusts.

## Decision

- Deployment is a single `compose.yaml` with four services: `db` (postgres:16-alpine),
  `cloud` (the metadata API), `scanner` (the local Flask app) and `proxy` (caddy:2-alpine).
- The Python images are built from `python:3.12-slim-bookworm`. Debian slim, not Alpine:
  PyMuPDF and scikit-learn publish manylinux wheels for glibc and none for musl, so Alpine
  would force a numpy source build that fails on this toolchain.
- The cloud image installs `psycopg[binary]==3.3.9` itself. The local image does not.
  Keeping one manifest and two images is cheaper than adding psycopg to the runtime
  requirements of a component that never uses it.
- Caddy terminates TLS with its local PKI (`tls internal`, `local_certs`). It is published on
  `127.0.0.1:8443`, not 443, so the demo needs no root and no certificate request to a public
  issuer. This is a local deployment; a public deployment needs Let's Encrypt, which Caddy
  also does with a one-line change.
- The database port is never published. Only the API container reaches `db`, over the private
  compose network.
- Provisioning, verification, backup/restore and rollback are four shell scripts under
  `scripts/`. They read secrets from the git-ignored `.env.deploy` and never take a password
  on the command line, where `ps` and shell history would keep it.
- Rollback is "restore the dump taken before the change", not a down-migration. `psql` cannot
  undo an ALTER, and a reverse migration file would give a false sense that it can.

## Consequences

- A single `scripts/setup.sh` takes a host with Podman from nothing to a working demo, and
  `scripts/verify_deployment.sh` proves it. Both are safe to re-run.
- The container runtime is an implementation detail: every script prefers `docker compose`
  and falls back to `podman-compose`, so the same commands work on either host.
- Operators must trust the local CA root once per workstation, documented in
  `docs/deployment.md`.
- psycopg still not being in `requirements.txt` means a plain `pip install -r
  requirements.txt` cannot run the cloud API. This is recorded as a limitation until the
  cloud API is accepted as a production component, at which point psycopg moves up into
  `requirements.txt` and the cloud image drops its extra layer.
- The demo is not hardened for a public network: no rate limiting beyond what the API already
  does, no log aggregation, no automatic retention job (an open item since
  `docs/security-audit-s5.md`).