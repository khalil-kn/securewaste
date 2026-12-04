# SCRUM-41 - Deployment validation

## Supported environment
Windows 11, Docker Desktop, Linux containers and Docker Compose.

## Installation
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup.ps1

The setup generates secrets, initializes PostgreSQL, applies migrations,
provisions credentials, exports the public CA and starts the services.

Trust the exported public CA manually before browser use.

Scanner: https://scanner.localhost:8443
Cloud API: https://localhost:8443

## Backup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\backup.ps1

Backups are stored locally under instance/backups.
Protect backups because they contain credential hashes and database records.

## Restore
Copy the backup into the database container and use pg_restore
against a separate database before attempting live recovery.

## Rollback
Stop the current deployment and restart the previously verified
Compose project using its original configuration and preserved volumes.

## Validation results
- Container startup: PASS
- PostgreSQL schema and migrations: PASS
- Automated setup after interruption: PASS
- HTTPS certificate validation: PASS (HTTP 200)
- Authenticated scanner synchronization: PASS (stored)
- Automated PostgreSQL backup: PASS
- Restore from exported backup: PASS (1 expected scan event)
- Previous deployment recovery: PASS

## Limitations
- Linux and Podman scripts are not validated.
- Uninterrupted fresh installation has not been retested.
- Rollback switches between preserved deployments; migration reversal
  and production disaster recovery are not validated.
- Local demonstration environment, not production hardened.
- Temporary exposed test credentials must not be reused.
- Never commit secrets, tokens, databases or backups.
