# Deployment guide

How to stand up the local scanner and the cloud metadata API on a fresh machine, verify the
result, back it up, and take it down again. Everything here uses free, open-source tooling
(Podman or Docker, PostgreSQL 16, Caddy) and is driven by four scripts under `scripts/`.

Decision record: `docs/adr/0013-single-host-containerised-deployment.md`.

---

## 0. What gets deployed

| Service | Image | Port | Purpose |
|---|---|---|---|
| `db` | `postgres:16-alpine` | 5432 (unpublished) | Cloud metadata: scan events, credentials, audit events |
| `cloud` | built from `Dockerfile` (`cloud-api` target) | 5001 (unpublished) | Flask metadata API over PostgreSQL |
| `scanner` | built from `Dockerfile` (`local-scanner` target) | 8000 (unpublished) | The local scan/redaction app |
| `proxy` | `caddy:2-alpine` | 8443 on `127.0.0.1` | TLS termination and routing |

PostgreSQL is never published to the host network. Only the `cloud` container can reach it,
over the private compose network. The proxy also serves the scanner at
`https://scanner.localhost:8443`.

---

## 1. Prerequisites

One of:

- Docker Engine with the Compose plugin, **or**
- Podman 6.2+ with `podman-compose` 1.6+ (used for the demo on this host; no Docker daemon is
  installed)

Both are used interchangeably: every script prefers `docker compose` and falls back to
`podman-compose` automatically. Nothing else is required on the host, not even `psql`.

Also required: `openssl` (key generation) and `gzip` (backups).

**No PostgreSQL client is installed on this host.** That is deliberate. The scripts run
`psql`, `pg_dump`, `createdb` and `dropdb` *inside* the `db` container, so the host has no
PostgreSQL packages to install, keep patched, or accidentally point at production.

---

## 2. Provision a fresh environment

```bash
scripts/setup.sh
```

On a machine with Docker:

```bash
scripts/setup.sh   # same; the runtime is auto-detected
```

What the script does, in order:

1. **Checks prerequisites** (`podman`/`docker`, `openssl`).
2. **Generates secrets once** into `.env.deploy` (mode `0600`, git-ignored):
   `SECUREWASTE_SECRET_KEY`, `SECUREWASTE_HMAC_KEY` (32 bytes of entropy each) and
   `POSTGRES_PASSWORD` (24 bytes). Re-running the script reuses them. Delete `.env.deploy`
   to regenerate, which rotates every derived credential.
3. **Builds and starts** `db` and `cloud`.
4. **Waits** for `/health` to answer before continuing.
5. **Applies the schema**: if the data volume is empty it runs `cloud_api/schema.sql`, then
   records `000_schema_migrations.sql`, then `001`-`005` in order with
   `-v ON_ERROR_STOP=1`; if a volume already exists it applies only the numbered migration
   files, which are written to be idempotent on a fresh schema.
6. **Bootstraps the initial administrator** through `scripts/manage_credentials.py
   bootstrap --confirm-bootstrap`, which prints the plaintext token **exactly once** and
   refuses to do so in a non-interactive terminal. Save it before closing the terminal.
7. **Writes `instance/scanner.env`** with the sync settings the local app needs.

### Provisioning the scanner credential

The bootstrap only creates the administrator. The scanner needs its own least-privilege
credential. Follow `docs/auth_client.md` "Enrolling a scanner client", then write the token
to the git-ignored file the scripts read:

```bash
echo "<token>" > instance/scanner-token.txt
chmod 600 instance/scanner-token.txt
```

> **Why a file and not the environment:** the scripts read it, so the operator never passes a
> token on argv where `ps` and shell history would keep it. The file is under `instance/`,
> which `.gitignore` already excludes.

### Trust the local CA (once per workstation)

Caddy mints its own root certificate on first start and keeps it in the `caddy-data` volume:

```bash
podman cp "$(podman-compose -f compose.yaml ps -q proxy):/data/caddy/pki/authorities/local/root.crt" \
  ./instance/root.crt
sudo cp ./instance/root.crt /usr/local/share/ca-certificates/securewaste-local.crt
sudo update-ca-certificates
```

Without this step browsers and `curl` report an untrusted certificate. Use `curl -k` to
bypass it in testing.

---

## 3. Run the local scanner

The scanner container runs the Flask dev server bound to `0.0.0.0:8000` inside the private
network. For a demo where the operator also wants to point a browser at the app:

```bash
. instance/scanner.env
flask --app securewaste run
```

`instance/scanner.env` sets `CLOUD_API_URL=https://localhost:8443` (the proxy, so the client
gets a trusted TLS connection even with the local CA trusted) and `CLOUD_API_TOKEN` from the
file. `SYNC_ENABLED=true` turns the metadata sync on; set it to `false` to run the scanner
completely offline — the rest of the app is unaffected.

For the fully-containerised variant:

```bash
scripts/setup.sh
podman-compose -f compose.yaml up -d --build
```

---

## 4. Verify

```bash
scripts/verify_deployment.sh                     # https://localhost:8443 by default
scripts/verify_deployment.sh --url https://my-host   # anything you deployed yourself
```

The script checks, and exits non-zero on the first failure, so it works as a post-deploy
gate:

| Check | Expected |
|---|---|
| `GET /health` unauthenticated | `200` |
| TLS handshake on the base URL | completes |
| `GET /api/v1/scans` without a token | `401` or `403`, never `200` |
| `POST /api/v1/scans` with the scanner token | `201` |
| `POST /api/v1/scans` carrying `document_text` | `400` — the ADR-0006 guarantee is enforced at the boundary, not just at the table |

The last two are the acceptance criteria "health and authenticated sync verified".

---

## 5. Migrations

A fresh deployment gets `cloud_api/schema.sql` plus `000`-`005`. On an existing deployment
`scripts/setup.sh` detects the populated volume and applies only the pending files.

Migration rules (from `cloud_api/migrations/README.md`):

- Apply in numeric order with `psql` and `-v ON_ERROR_STOP=1`.
- `000_schema_migrations.sql` creates the tracking table and is a no-op on top of a schema
  created from `schema.sql`.
- **Take a backup before applying any migration** (`scripts/backup_restore.sh backup`). The
  ALTER statements are not reversible by re-running files.

---

## 6. Backup and restore

```bash
scripts/backup_restore.sh backup              # → instance/backups/<UTC-timestamp>.sql.gz
scripts/backup_restore.sh smoke [name]        # proves a dump round-trips, non-destructively
scripts/backup_restore.sh restore <name>      # drops and recreates the database (confirmation required)
```

`smoke` is the acceptance criterion "backup/restore smoke test": it restores the dump into a
scratch database and compares `scan_events` row counts against the live database, without
touching it.

Dumps are written with `--no-owner --no-privileges --clean --if-exists`, so a dump is
self-restoring and is exactly what the rollback path consumes.

> `instance/backups/` is git-ignored. Databases hold scan metadata only, no document text, but
> the hashed credential material and employee identities are in there — treat a dump like a
> secret.

---

## 7. Rollback

Migrations are not reversible with `psql`. The supported rollback is a restore.

```bash
scripts/rollback.sh app                 # stop the application containers, keep the database
scripts/rollback.sh db <dump-name>      # restore the pre-change database
scripts/rollback.sh all <dump-name>     # stop, restore, and re-apply the schema
```

`all` re-applies `cloud_api/schema.sql` after the restore so a dump taken before a migration
lands on a consistent schema. Re-issue credentials if the restored dump predates them
(`docs/credential-lifecycle.md`, "Lockout and recovery").

Then verify: `scripts/verify_deployment.sh`.

---

## 8. Dependency versions

| Component | Version | Where pinned |
|---|---|---|
| Python | 3.12 | `pyproject.toml` `requires-python`, `Dockerfile`, CI |
| PostgreSQL | 16 | `compose.yaml`, CI service container |
| Caddy | 2-alpine | `compose.yaml` |
| Flask | 3.1.3 | `requirements.txt` |
| Flask-WTF | 1.3.0 | `requirements.txt` |
| PyMuPDF | 1.28.2 | `requirements.txt` |
| numpy | 2.2.6 | `requirements.txt` |
| scikit-learn | 1.6.1 | `requirements.txt` |
| joblib | 1.4.2 | `requirements.txt` |
| python-dotenv | 1.2.4 | `requirements.txt` |
| psycopg | 3.3.9 | `requirements-dev.txt` **and** the `cloud-api` image stage |

`requirements-dev.txt` also pins `pytest`, `ruff` and `pip-audit`, matching CI.

---

## 9. The psycopg / Docker gap

**`requirements.txt` does not contain psycopg**, even though eleven `cloud_api` modules import
it. The cloud API is the only component that talks to PostgreSQL; the local scanner never
does. psycopg therefore lives in `requirements-dev.txt` and is installed by the `cloud-api`
image stage in the `Dockerfile`:

```dockerfile
FROM base AS cloud-api
RUN pip install "psycopg[binary]==3.3.9"
COPY cloud_api ./cloud_api
```

Two consequences to know before you deploy:

1. `pip install -r requirements.txt` **cannot** run the cloud API. It fails with
   `ModuleNotFoundError: No module named 'psycopg'`. Use `requirements-dev.txt`, or the image.
2. The `binary` extra matters. `psycopg[binary]` ships a wheel that links `libpq` from the
   `psycopg-binary` package, so the image needs no `libpq-dev`, no `pg_config` and no
   PostgreSQL client headers. Installing plain `psycopg` inside a container **fails** to build
   against a PostgreSQL that is not installed, which is the classic
   "pg_config executable not found" Docker failure.

### Platform-specific workaround: glibc, not musl

The images use `python:3.12-slim-bookworm`, Debian, not Alpine. This is the workaround for a
concrete, reproducible failure:

- PyMuPDF and scikit-learn publish `manylinux` wheels for glibc (`x86_64`) and **no** musl
  wheel.
- Alpine is musl, so `pip install` would fall back to a source build of numpy 2.2.6.
- On a GCC 16 toolchain that build fails with
  `cc1plus: error: attribute 'target' argument 'evex512' is unknown`, which is exactly what
  happens with the system Python 3.14 on this host.

Debian slim avoids the whole class of problem: every dependency installs from a wheel, the
image build needs no compiler, and it stays small.

If you must use Alpine, the workaround is to install the Rust and GCC toolchain plus
`scikit-learn` from the community repository, and accept the build time. It is not
recommended here.

### Runtime detection

Every script picks the compose front end:

```bash
compose() { docker compose "$@"; }
command -v docker >/dev/null 2>&1 || compose() { podman-compose "$@"; }
```

and `podman-compose` 1.6.0 does **not** support the `${VAR:?message}` "required variable"
syntax. The `compose.yaml` keeps the defaults (which work on both), and `scripts/setup.sh`
exports the token from its git-ignored file before invoking compose, so the stack starts on
either runtime.

---

## 10. Limitations

These are the known gaps. None of them block the demo, all of them must be fixed before this
deployment is presented as production-ready.

1. **TLS is local-only.** Caddy signs certificates with its own CA. The API is reachable only
   from the workstation. A real deployment needs a public DNS name and Let's Encrypt — a
   three-line change to `deploy/Caddyfile` — plus a firewall, which this setup deliberately
   does not configure.
2. **The local CA root must be trusted by hand** (step 2 of section 2). Anything that does
   not trust it will reject the connection. `curl -k` works around it in tests.
3. **Flask's development server serves both apps.** `python -m flask run` and
   `python -m cloud_api` are single-process and not tuned for concurrency. Both are correct
   for a single-user desk tool (ADR-0002); production needs `gunicorn` or equivalent.
4. **No rate limiting at the proxy.** The API's own bounds (8 MiB body, per-credential
   authentication) are unchanged, but Caddy adds no request-rate limit or delay.
5. **No automated backups.** `scripts/backup_restore.sh backup` is manual; nothing schedules
   it and nothing tests a restore automatically. This closes the open retention item in
   `docs/security-audit-s5.md` only for the operator who remembers to run it.
6. **The database password is generated, not rotated.** It is written once to `.env.deploy`.
   Rotating it means rotating the volume, since the deployment has no secret store.
7. **The committed pickle model is still a trust boundary.** Both images copy
   `securewaste/models/`, including `classifier_pipeline.pkl`. If the image can be modified,
   the model can be modified. Unchanged by this deployment, and still listed as a residual
   risk in `docs/security-audit-s5.md`.
8. **No automatic redaction retention.** Redacted PDFs accumulate in `scanner-data`. Nothing
   deletes them.
9. **Test coverage of the deployment is smoke-level.** `scripts/verify_deployment.sh` checks
   the contract through HTTP, not from inside Python. The functional test suite
   (`tests/`, `cloud_api/tests/`) is unchanged by this work.

---

## 11. Quick reference

```bash
scripts/setup.sh                              # fresh environment, secrets, schema, admin
echo "<token>" > instance/scanner-token.txt   # plus the enrollment in docs/auth_client.md
scripts/verify_deployment.sh                 # health + authenticated sync + contract
scripts/backup_restore.sh backup             # before any migration
scripts/backup_restore.sh smoke              # prove the dump
scripts/rollback.sh all <dump-name>          # take it back
podman-compose -f compose.yaml down           # remove the stack, keep volumes
podman-compose -f compose.yaml down -v        # remove the stack and the data
```