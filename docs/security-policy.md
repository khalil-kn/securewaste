# Security Policy Management (SCRUM-35)

## Architecture

Administrators publish validated, versioned detection policies through
the cloud API. Policies are stored in PostgreSQL using migration 005.

Authenticated employees, administrators and security officers can
retrieve the current policy. Only administrators can publish changes.

## API

- GET /api/v1/policy: retrieve the current policy.
- PUT /api/v1/policy: publish a new policy using expected_version.

Stale updates return HTTP 409. Invalid policies return HTTP 400.
Unauthorized requests return HTTP 401 or 403.

## Security controls

- Mandatory email, phone, payment card, IBAN and secret detection.
- Configurable optional categories and literal keywords.
- Validated recommendations.
- Fixed classification labels and risk configuration.
- Transactional policy publication and audit recording.
- HTTPS required for remote policy retrieval.
- Redirects disabled during policy retrieval.
- Bounded response and policy sizes.
- Atomic local cache replacement.
- Rejection of older and conflicting policy versions.
- Policy version displayed on document results.

## Privacy and offline operation

Policy retrieval does not transmit document content, filenames,
matched values or extracted text.

The scanner retains the last valid approved policy when the cloud
is unavailable. Without a cached policy, local defaults are used.

Detection masking remains active for supported rules even when
their categories are excluded from reported findings.

## PDF redaction

Retained scans record a fingerprint of the effective policy,
confidence threshold and underlying detection ruleset.

If the effective configuration changes, redaction requires rescanning.
Legacy retained scans without the fingerprint also require rescanning.

## Limitations

The local policy cache is not cryptographically signed or tamper-proof.
Cache rollback protection depends on retaining the previous valid cache.
The synchronization lock protects threads within one process.
Policies are not guaranteed to be current during offline operation.
Detection remains limited to supported patterns and text-based documents.
Production deployment and HTTPS configuration require separate validation.
Risk threshold changes remain outside SCRUM-35.
