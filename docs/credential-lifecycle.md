# SCRUM-34 - Persistent Credential Lifecycle

## Architecture

SecureWaste extends the existing SCRUM-29 Bearer authentication
and RBAC implementation with persistent PostgreSQL identities.

- Each employee has a unique UUID.
- Roles: employee, admin, security_officer.
- Credentials are generated using cryptographically secure randomness.
- Only SHA-256 token hashes are stored in PostgreSQL.
- Plaintext credentials are returned only during issuance or rotation.
- Expired and revoked credentials are rejected.
- Role changes take effect on subsequent authentication.
- Deactivation revokes all employee credentials.
- Database authentication is the default.
- Database failures do not trigger environment authentication fallback.

## Database setup

For existing deployments, apply migrations in numerical order,
including 003_scrum34_credentials.sql.

For fresh installations, apply cloud_api/schema.sql.

## Initial administrator

Set CLOUD_DATABASE_URL securely in the operator environment.

Run:

    python -m scripts.manage_credentials bootstrap --ttl-seconds 86400 --confirm-bootstrap

Bootstrap requires an interactive terminal and refuses to create
another initial administrator when an administrator already exists.

Store the returned token securely. Never commit, log, share,
or include credentials in screenshots.

## Migration from SCRUM-29

1. Back up the database.
2. Apply the required schema migrations.
3. Suspend legacy credential changes during migration.
4. Supply the existing CLOUD_API_CREDENTIALS configuration securely.
5. Run:

       python -m scripts.manage_credentials migrate

6. Verify imported identities, roles and credential expiration.
7. Verify that at least one usable administrator credential exists.
8. Set CLOUD_AUTH_MODE=database and restart the cloud API.
9. Verify individual authentication and scan ownership.
10. Remove the legacy credential configuration after verification.

Migration preserves employee UUIDs, token hashes and expiration.
Repeated migration skips existing credentials and does not restore
revoked credentials or reactivate inactive employees.

Legacy environment authentication remains available only through
explicit configuration. It must not be used as a fallback after
database credential revocation.

## Administrator API

All management endpoints require an authenticated administrator.

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | /api/v1/employees | Create employee |
| GET | /api/v1/employees/{id} | Read employee |
| PATCH | /api/v1/employees/{id}/role | Change role |
| POST | /api/v1/employees/{id}/credentials | Issue credential |
| GET | /api/v1/employees/{id}/credentials | List credential metadata |
| POST | /api/v1/credentials/{id}/rotate | Rotate credential |
| POST | /api/v1/credentials/{id}/revoke | Revoke credential |
| POST | /api/v1/employees/{id}/deactivate | Deactivate employee |

Employee creation and role changes accept a role field.

Credential issuance and rotation accept ttl_seconds.

Credential management responses must not be cached.

## Individual scanner enrollment

1. An administrator creates an employee identity.
2. The administrator issues an individual credential.
3. The credential is delivered through a secure channel.
4. The employee configures CLOUD_API_URL and CLOUD_API_TOKEN
   in the local scanner environment.
5. Restart the scanner and verify metadata synchronization.

Use HTTPS for deployed cloud communication.

The authenticated employee UUID determines scan ownership.
The scanner must not use shared employee credentials.

## Rotation and logout

Rotation atomically issues a replacement credential and revokes
the previous credential.

The employee must replace the local token and restart the scanner.

To disconnect locally, remove CLOUD_API_TOKEN and restart the
scanner. To invalidate the credential server-side, an administrator
must revoke it.

The current implementation uses Bearer credentials rather than
browser login sessions.

## Administrator lockout and recovery

Management operations cannot revoke, deactivate or demote the
last administrator if doing so leaves no usable administrator.

PostgreSQL advisory locks serialize credential management operations.

Maintain at least two independent administrator identities and
rotate their credentials before expiration.

Natural expiration can still leave the system without an
administrator. Bootstrap is not a recovery mechanism for existing
administrator identities.

Recovery requires an authorized database operator and a separately
reviewed recovery procedure. Do not enable legacy authentication
to bypass revoked credentials.

## Privacy and security

- No plaintext tokens in database storage.
- No token hashes in credential listing responses.
- No document contents in credential management operations.
- No authentication fallback during database outages.
- Parameterized database queries.
- Explicit administrator authorization.
- Atomic rotation and rollback on rejected operations.
- HTTPS required for deployed transport.

## Verification

Security tests cover:

- Employee identity and ownership.
- Role enforcement.
- Expiration and revocation.
- Employee deactivation.
- Atomic and concurrent credential rotation.
- Migration idempotency.
- Preservation of existing roles and expiration.
- Prevention of revoked credential restoration.
- Administrator bootstrap.
- Administrator lockout protection.
- Database outage handling.
- Secure default authentication configuration.

## Remaining limitations

- Persistent security audit integration belongs to SCRUM-36.
- Administrator recovery requires a reviewed operator procedure.
- Individual enrollment currently uses secure manual token delivery.
- Repository-level concurrent rotation is tested; concurrent HTTP
  rotation is not independently tested.
- Production HTTPS and database access controls require deployment
  verification under SCRUM-39.
