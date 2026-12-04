#!/usr/bin/env bash
# Backup and restore the cloud metadata database.
#
#   scripts/backup_restore.sh backup  [name]      # pg_dump → instance/backups/<name>.sql.gz
#   scripts/backup_restore.sh restore <name>      # drop + recreate + restore the dump
#   scripts/backup_restore.sh smoke [name]        # backup, restore into a scratch DB, compare
#
# Restore is destructive: it drops the target database first. Run `smoke` (non-destructive,
# uses a separate scratch database) to prove a dump is good before trusting it.

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
ACTION=${1:-}
NAME=${2:-$(date -u +%Y%m%dT%H%M%SZ)}
BACKUP_DIR="$ROOT/instance/backups"
DUMP="$BACKUP_DIR/$NAME.sql.gz"

[ -n "$ACTION" ] || { echo "Usage: $0 backup|restore|smoke [name]" >&2; exit 2; }
mkdir -p "$BACKUP_DIR"

# Secrets come from .env.deploy so the operator never passes a password on argv
# (it would be visible in ps and the shell history).
set -a; . "$ROOT/.env.deploy"; set +a
: "${POSTGRES_PASSWORD:?run scripts/setup.sh first}"
# POSTGRES_USER/POSTGRES_DB only exist as compose-level defaults (compose.yaml), so they
# are re-declared here with the same values the db service was started with.
DB_USER="${POSTGRES_USER:-securewaste}"
DB_NAME="${POSTGRES_DB:-securewaste_cloud}"

# podman-compose takes global flags BEFORE the subcommand, docker compose takes them
# after, so the wrapper puts the -f flag in the right place for whichever tool is present.
if command -v docker >/dev/null 2>&1; then
  compose() { docker compose -f "$ROOT/compose.yaml" "$@"; }
else
  compose() { podman-compose -f "$ROOT/compose.yaml" "$@"; }
fi

# Postgres helpers. The command string is built inside the container, so the $POSTGRES_*
# references are escaped here and expanded there. `$*` must stay inside double quotes so the
# SQL flags survive as one argument to `sh -c` instead of being split into words.
psql() {
  compose exec -T db sh -c \
    "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d \$POSTGRES_DB -v ON_ERROR_STOP=1 \"$*\""
}
createdb() {
  compose exec -T db sh -c \
    "PGPASSWORD=\$POSTGRES_PASSWORD createdb -U \$POSTGRES_USER \"$*\""
}
dropdb() {
  compose exec -T db sh -c \
    "PGPASSWORD=\$POSTGRES_PASSWORD dropdb --if-exists -U \$POSTGRES_USER \"$*\""
}

case "$ACTION" in
  backup)
    # --clean --if-exists makes the dump self-restoring: re-running it drops the objects it
    # recreates, which is what the rollback path relies on.
    compose exec -T db sh -c \
      "PGPASSWORD=\$POSTGRES_PASSWORD pg_dump -U \$DB_USER -d \$DB_NAME \
       --no-owner --no-privileges --clean --if-exists" \
      | gzip -9 > "$DUMP"
    echo "Backup written: $DUMP ($(du -h "$DUMP" | cut -f1))"
    ;;

  restore)
    [ -s "$DUMP" ] || { echo "ERROR: $DUMP is missing or empty" >&2; exit 1; }
    echo "This DROPS and recreates $DB_NAME from $DUMP."
    printf 'Type the database name to confirm: ' >&2
    read -r confirm
    [ "$confirm" = "$DB_NAME" ] || { echo "aborted" >&2; exit 1; }
    psql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='$DB_NAME' AND pid<>pg_backend_pid()" -c '\q' >/dev/null
    dropdb "$DB_NAME"
    createdb "$DB_NAME"
    gzip -dc "$DUMP" | psql -f - >/dev/null
    echo "Restored $DB_NAME from $DUMP"
    ;;

  smoke)
    # Proves the dump round-trips without touching the live database, which is the
    # acceptance criterion "backup/restore smoke test".
    SCRATCH="${DB_NAME}_smoke"
    [ -s "$DUMP" ] || { echo "ERROR: $DUMP is missing or empty; run backup first" >&2; exit 1; }
    live=$(psql -tAc "SELECT count(*) FROM scan_events")
    dropdb "$SCRATCH"
    createdb "$SCRATCH"
    compose exec -T db sh -c \
      "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d $SCRATCH -v ON_ERROR_STOP=1 -f -" \
      < <(gzip -dc "$DUMP") >/dev/null
    restored=$(compose exec -T db sh -c \
      "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d $SCRATCH -tAc 'SELECT count(*) FROM scan_events'" 2>/dev/null | tr -d '\r')
    dropdb "$SCRATCH"
    if [ "$live" = "$restored" ]; then
      echo "SMOKE OK: scan_events live=$live restored=$restored ($DUMP)"
    else
      echo "SMOKE FAILED: scan_events live=$live restored=$restored" >&2
      exit 1
    fi
    ;;

  *) echo "unknown action: $ACTION (backup|restore|smoke)" >&2; exit 2 ;;
esac