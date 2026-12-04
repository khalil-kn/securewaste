# End-to-end acceptance and regression (SCRUM-38)

Owner: Khalil Knaissi · Date: 4 Dec 2026 · Status: **not ready to close**: 1 high defect open (D8); D1, D3, D5 fixes in review

## 1. Release candidate and environment

| Item | Value |
|---|---|
| Candidate | `main` @ `42dd7fb`, re-tested on `main` @ `b0cbfb1` (adds PR #26, salary detection). Fixes tested on top: branches `fix/scrum-40-*` |
| Environment | Linux x86-64, Python 3.13.18, SQLite 3.53.1, PostgreSQL 16.15 (isolated local DB, time zone Africa/Tunis) |
| Configuration | Defaults (10 MB, 100 pages, 2 M characters), risk on, model baseline-v1. No secret values recorded |
| Setup | `pip install -r requirements-dev.txt`, `psql … < cloud_api/schema.sql`, `pytest -q`, `ruff check .` |
| GitHub CI on `42dd7fb` | test: success |

## 2. Overall result

| Run | Tests | Passed | Failed | Notes |
|---|---|---|---|---|
| `main` `42dd7fb` + new acceptance tests (`test/scrum-38-acceptance`) | 717 | 712 | 4 | 3 = D3 (time zone), 1 = D1 (fresh install); plus A07 expected failure (D4) |
| `integration/s5-local` = acceptance branch + fixes D1, D3, D5 | 748 | 747 | 0 | 1 expected failure: A07 salary (D4, Nour's fix not merged yet) |
| `main` `b0cbfb1` (with PR #26) + acceptance + fixes D1, D3, D5 | 761 | 761 | 0 | A07 now passes: salary masked on the page and removed from the redacted PDF |
| `ruff check .` / `ruff format --check .` | – | clean | – | on both. Runs started from a clean checkout (generated fixtures deleted) |

New files: `tests/acceptance/test_s5_acceptance.py`, fixtures in `tests/fixtures/acceptance_s5/` (F01 2-page
Google Docs PDF, F02 3-page PDF; fictional data), holdout in `tests/fixtures/holdout_s5/`.

## 3. Acceptance matrix

Expected results were written before testing (fixture README). "Auto" = automated test, re-run on every CI build.

| ID | Requirement | Fixture / input | Expected | Actual (`42dd7fb`) | Result | Evidence |
|---|---|---|---|---|---|---|
| A01 | Upload and extraction | F01, F02, TXT; generated .exe, fake/broken/encrypted PDF, empty, Latin-1, 101 pages, > 10 MB; image-only | Valid files scanned; bad files refused safely, no trace or echoed content | As expected. Image-only refused with 422 (no OCR) | Pass | Auto `test_a01_*` (11 cases) |
| A02 | Detection and masking | F01, F02 | Correct categories and pages, raw e-mails/phones never in the page | 4 e-mails, 3 phones, 1 label on F01; pages 2/3 on F02; no raw value | Pass | Auto `test_a02_*` |
| A03 | Four labels | One text per label | Each label shown with its review state | All four shown | Pass | Auto `test_a03_*`; quality in `ml-evaluation-s5.md` |
| A04 | Model fallback | Missing / empty model file; prediction exception | Findings kept, fallback or "unavailable" shown explicitly | As expected, committed model untouched | Pass | Auto `test_a04_*` |
| A05 | Independent risk | F02 (label Highly Confidential, few findings); AWS key text | Risk follows findings | F02 Low; key text Critical | Pass | Auto `test_a05_*`; unit `test_risk*.py` |
| A06 | Redaction | F01 (2 pages, repeated e-mail) | Selected values absent from downloaded copy, 2 pages, original unchanged; works on fresh install | All selected values absent; **fresh install → HTTP 500** | **Fail → fixed** (D1) | Auto `test_a06_*`; 11 redaction test files |
| A07 | Salary regression | F01 (`Salary: 3500 TND`) | Amount not shown in clear, removed by redaction | `42dd7fb`: `3500` visible. `b0cbfb1` (PR #26): masked and removed from the redacted PDF | **Pass** after PR #26 | Auto `test_a07_*`, `test_a06_*` |
| A08 | Authenticated sync | Event with valid credential | Stored; only approved metadata sent | As expected | Pass | `test_a_valid_scan_is_stored`, `test_outgoing_request_contains_only_allowed_metadata` |
| A09 | Duplicate event | Same `event_id` twice | 409 `duplicate_event`, one row | As expected | Pass | `test_scans.py`, `test_a_duplicate_event_is_still_a_conflict_for_the_same_employee` |
| A10 | Invalid credentials | Missing, unknown, expired, revoked | 401/403, same answer; local scan still works | As expected | Pass | `test_auth.py` (32), `test_credential_lifecycle.py` (22) |
| A11 | Employee isolation | Two employees | Own history/stats only | As expected | Pass | `test_an_employee_sees_only_their_own_history`, `…may_not_ask_for_another_employees_history/statistics` |
| A12 | Admin dashboard | Admin vs employee | Stats, filters, pagination for admin only | As expected; history ordering fails outside UTC | Pass after D3 fix | `test_stats.py`, `test_insights.py`, `test_security_admin.py`, `test_history.py` |
| A13 | Policy | Publish, invalid, stale version, offline | Valid published; invalid/conflict rejected; last valid offline policy | As expected | Pass | `test_policy.py`, `test_security_policy.py` |
| A14 | Audit | Officer vs others | Officer reads metadata only; others denied; no tokens or values | As expected | Pass | `test_audit.py` (22): role isolation, privacy, correlation id |
| A15 | Offline / errors | Cloud refused, hung, 401/403/500 | Local scan works, failure explicit | As expected; hung cloud waits 6 s (D6) | Pass | `test_sync_service.py` (34), `performance-s5.md` |

Cloud items ran against an isolated PostgreSQL database: 204 cloud API tests + 100 web/sync tests, all passing
after fix D3.

## 4. Defects

| ID | Severity | Description | Reproduction | Owner | Status |
|---|---|---|---|---|---|
| D1 | High | Fresh install: choosing "redact this PDF" before `flask init-db` → HTTP 500 | `test_a06_redaction_on_a_fresh_install_without_init_db` | Khalil | Fixed on `fix/scrum-40-db-auto-init` (local, needs review) |
| D2 | ? | A PDF with Content Credentials was reported as rejected | Not reproducible with F01/F02 or a generated PDF with embedded files / owner-only encryption | Reporter + Nour | Need the original file, error code and commit |
| D3 | Low | Cloud timestamps follow the PostgreSQL server time zone | 3 `test_history.py` tests fail on a non-UTC server | Jawed | Fixed on `fix/scrum-40-cloud-utc` (local, needs review) |
| D4 | **High** (privacy) | Salary amounts were not detected, so they appeared in clear in masked context and stayed in redacted PDFs | `test_a07_*` | Nour | **Fixed** by PR #26 (`b0cbfb1`), verified by A06/A07 |
| D5 | **High** | Secret rule missed 19 of 25 secret documents (prefixed keys, sentences, tokens, codes) and counted `JWT_SIGNING_SECRET` as a label | `ml-evaluation-s5.md` §5 | Khalil | Fixed on `fix/scrum-40-secret-detection` (local): 23 of 25 |
| D6 | Low | Hung cloud: policy refresh and sync each wait the full timeout (6 s) | `performance-s5.md` | Jawed / Nour | Open |
| D7 | Low | Hung cloud DB: store and audit each wait 5 s (10 s) | `performance-s5.md` | Nour | Open |
| D8 | **High** | Classifier shows 9 of 25 secret documents as Internal on new text (risk card now flags 8 of them) | `ml-evaluation-s5.md` | Khalil + team | Open: needs a team decision (recommendation 1 in `ml-evaluation-s5.md`) |
| D9 | Medium | Review flag raised on 100% of new documents (confidence always < 0.60) | `ml-evaluation-s5.md` | Khalil + team | Open: recalibrate on a dev set |

## 5. Gate

| Gate item | State |
|---|---|
| Full pytest, Ruff, CI on the candidate | Local pass on `integration/s5-local`; CI pending (nothing pushed) |
| Reproducible evidence and traceability | This file, `performance-s5.md`, `ml-evaluation-s5.md`, `docs/evidence/s5/` |
| No unresolved critical/high defects | **No**: D8 open; D1 and D5 fixed but not yet reviewed or merged |
| Limitations documented | Yes, in all three documents |

**Decision:** SCRUM-38 stays open until D1, D3 and D5 are reviewed and merged and the team decides on D8.
Re-run this matrix on the final merged commit.

## 6. Limitations

Synthetic fixtures only. Cloud acceptance relies on the existing automated cloud tests (Flask test clients on a
real PostgreSQL database), not on two separately deployed services. Browser rendering was not re-tested in this
run (`feat/scrum-46-risk-browser-tests` passed 7/7 on `42dd7fb` earlier today).
