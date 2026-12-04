#!/usr/bin/env bash
# Roll back a deployment, in the order that keeps data safe.
#
#   scripts/rollback.sh db <dump-name>   # restore the pre-migration database dump
#   scripts/rollback.sh app              # stop the stack
#   scripts/rollback.sh all <dump-name>  # stop, restore, and re-provision the schema
#
# Migrations 001-005 are NOT reversible by re-running files: `psql` cannot undo an ALTER.
# The supported rollback path is "restore the dump taken before the change", which is why
# scripts/backup_restore.sh must have been run before any migration.

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
ACTION=${1:-}
NAME=${2:-}

case "$ACTION" in
  ""|help|-h)
    echo "Usage: $0 db <dump-name> | app | all <dump-name>" >&2
    exit 2
    ;;
esac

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
# flags survive as one argument to `sh -c` instead of being split into words.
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

stop_app() {
  echo "Stopping the application containers (the database keeps running so it can be restored)"
  compose stop cloud scanner proxy
}

restore_db() {
  [ -n "$NAME" ] || { echo "ERROR: $0 db requires the backup name" >&2; exit 2; }
  [ -s "$ROOT/instance/backups/$NAME.sql.gz" ] || { echo "ERROR: no backup named $NAME" >&2; exit 1; }

  echo "This DROPS and recreates $DB_NAME from instance/backups/$NAME.sql.gz"
  printf 'Type the database name to confirm: ' >&2
  read -r confirm
  [ "$confirm" = "$DB_NAME" ] || { echo "aborted" >&2; exit 1; }

  compose exec -T db sh -c \
    "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d \$POSTGRES_DB \
     -c \"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='\$POSTGRES_DB' AND pid<>pg_backend_pid()\"" >/dev/null
  dropdb "$DB_NAME"
  createdb "$DB_NAME"
  gzip -dc "$ROOT/instance/backups/$NAME.sql.gz" \
    | compose exec -T db sh -c \
        "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d $DB_NAME -v ON_ERROR_STOP=1 -f -" \
    >/dev/null
  echo "Database restored from $NAME"
}

reprovision() {
  echo "Re-provisioning the schema and credentials on the restored database"
  cat "$ROOT/cloud_api/schema.sql" \
    | compose exec -T db sh -c \
        "PGPASSWORD=\$POSTGRES_PASSWORD psql -U \$POSTGRES_USER -d \$POSTGRES_DB -v ON_ERROR_STOP=1 -f -" >/dev/null
  echo "Schema applied. Re-issue credentials if the restored dump predates them:"
  echo "  docs/credential-lifecycle.md"
}

case "$ACTION" in
  app) stop_app ;;
  db)  restore_db ;;
  all) stop_app; restore_db; reprovision ;;
  *) echo "unknown action: $ACTION (db|app|all)" >&2; exit 2 ;;
esac

echo
echo "Rolled back ($ACTION). Verify the result with: scripts/verify_deployment.sh"