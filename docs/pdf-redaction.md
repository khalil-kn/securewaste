# SCRUM-25 - Selective PDF Redaction

## Objective

Allow users to permanently remove selected sensitive text
from PDF documents while preserving the original file.

## Workflow

1. Upload and validate a PDF.
2. Extract text and detect sensitive findings locally.
3. Explicitly opt in to local document retention.
4. Select findings for redaction.
5. Re-detect selected values using HMAC fingerprints.
6. Map selected values to PDF page coordinates.
7. Apply genuine PDF redaction using PyMuPDF.
8. Remove standard metadata and XML metadata.
9. Reopen and verify the generated PDF.
10. Independently re-run sensitive data detection.
11. Allow downloading only verified outputs.

## Security controls

- Explicit user selection of findings.
- Page-specific HMAC target identification.
- Original document SHA-256 integrity verification.
- No raw detected values persisted in SQLite.
- UUID-based storage filenames.
- Parameterized SQL queries.
- CSRF protection for state-changing requests.
- Path validation and symbolic link rejection.
- No overwriting of original documents.
- Temporary output cleanup.
- Fail-closed verification.
- No download for incomplete or failed redactions.
- Cache-Control: no-store.

## Local storage and retention

Original PDFs explicitly retained for redaction are stored
under originals/. Verified outputs are stored under sanitized/.

Users can manage retained documents through GET /documents.

Deleting a retained document removes its original, sanitized
outputs and associated database records.

Ordinary uploads remain temporary. This differs from a policy
requiring retention of every uploaded document.

Deletion is logical filesystem deletion, not forensic erasure.

## Supported PDF documents

Text-based, unencrypted PDF documents.

The implementation conservatively rejects PDFs containing
unsupported structures, including:

- Embedded attachments.
- Raster images.
- Interactive forms.
- Existing annotations.
- Links.
- Invisible text.
- Optional content layers.

OCR-based redaction is outside the current scope.

## Verification

Verification is performed at two levels:

1. PDF text extraction and target search.
2. Independent detection of selected findings.

Both stages must succeed before an output is published.

Verification is page-specific. Identical values on unselected
pages do not prevent a successful export.

## Known limitations

- Single-local-user MVP; no multi-user authorization.
- Run the application on localhost.
- Text matching may remove matching substrings beyond the
  intended detection boundary.
- Keyword redaction removes the selected keyword, not
  necessarily its associated sensitive value.
- No comprehensive forensic PDF sanitization guarantee.
- Concurrent redaction and deletion are not synchronized.
- Filesystem and database deletion are not atomic.
- Published output integrity is not rechecked on download.
- Full upload-to-download automated coverage is pending.

## Testing

62 redaction-related tests passed, covering core redaction,
verification, retention, routes, deletion, CSRF protection,
invalid scan identifiers and blocked unverified downloads.

Manual browser testing confirmed selective redaction,
original preservation and persistent document management.

Cloud API validator tests require a working PostgreSQL
driver environment and are excluded from local regression runs.
