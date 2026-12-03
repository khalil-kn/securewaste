# Security Audit Trail - SCRUM-36

## Architecture

The cloud API maintains a persistent PostgreSQL security audit trail
using the security_audit_events table.

Migration: cloud_api/migrations/004_scrum36_audit.sql

## Audited operations

- Successful and failed authentication.
- Authorization denials.
- Scan synchronization.
- Individual scan reads, history and statistics.
- Employee creation, role changes and deactivation.
- Credential issuance, listing, rotation and revocation.
- Administrative employee reads.
- Security officer audit reads.

## Approved metadata

Each audit event contains only:

- audit_id: server-generated UUID.
- occurred_at: database-generated timestamp.
- actor_id: authenticated employee UUID, when known.
- action: approved operation identifier.
- outcome: success, failure or denied.
- correlation_id: server-generated request UUID.

Passwords, bearer tokens, token hashes, raw documents, filenames,
document snippets and matched sensitive values are excluded.

## Transaction guarantees

Successful administrative operations and scan insertions are audited
within the same database transaction as the business operation.

If audit insertion fails, the operation is rolled back.

Authentication failures and rejected operations are recorded separately.
During database outages, persistent failure recording is best effort.

## Access control

GET /api/v1/audit/events

Required permission: audit:read.

Only the security_officer role has this permission.
Employees and administrators cannot retrieve audit records.

The API exposes no audit modification or deletion endpoints.

Responses include Cache-Control: no-store and X-Correlation-ID.

## Pagination

Default page size: 50.
Maximum page size: 100.
Maximum offset: 10000.

Examples:

GET /api/v1/audit/events?limit=20
GET /api/v1/audit/events?limit=20&offset=20
GET /api/v1/audit/events?limit=20&before=<audit_id>

Cursor pagination is recommended for active audit streams.
Use pagination.next_before to request the next page.

Offset and cursor parameters cannot be combined.
Invalid parameters and unknown cursors are rejected.

## Retention

Proposed retention period: 90 days, subject to Product Owner approval
and applicable organizational requirements.

Retention is managed by an authorized database operator.
No automatic deletion job is enabled.

Production retention procedures must address backups, incident
investigations, legal holds and authorized deletion.

## Deployment

Apply migration 004 before deploying the updated cloud API.
Fresh installations use the updated schema.sql.

Use HTTPS for deployed API transport.
Restrict database access and protect database backups.
Monitor audit persistence errors and database storage growth.

## Verification

Dedicated integration tests cover:

- Persistent database authentication.
- Role isolation and authorization denials.
- Anonymous authentication failures.
- Server-generated correlation identifiers.
- Audit metadata privacy.
- Administrative transaction rollback.
- Scan transaction rollback and successful retry.
- Read-only API enforcement.
- Pagination bounds and invalid parameters.
- Cursor pagination without duplicate results in tested scenarios.

Run:

python -m pytest cloud_api/tests/test_audit.py -v

## Known limitations

- The audit trail is not cryptographically tamper-evident.
- Privileged database operators can modify stored records.
- Database outages may prevent persistent failure recording.
- Offset pagination may shift when new events are inserted.
- Cursor pagination is not a historical database snapshot.
- Cursor pagination may return one final empty page.
- Deleted cursor anchors cannot be reused.
- Ownership-related HTTP 404 responses are recorded as failures.
- CLI bootstrap and legacy credential migration are not yet audited.
- Policy read and update actions are reserved for SCRUM-35 integration.
- Retention automation is not implemented.
- Production database privilege separation requires deployment review.
