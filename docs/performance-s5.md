# Performance and reliability (SCRUM-40)

Owner: Khalil Knaissi · Date: 4 Dec 2026 · Release candidate: `main` @ `42dd7fb` · Status: **ready for peer review**

## 1. Summary

- Normal documents (1–10 pages, short TXT) are scanned in **6–11 ms median**; 100 pages (the page limit) in
  **35 ms**. The slowest accepted input is a 1.9-million-character TXT at **2.2 s** (2.6 s after fix D5).
- Every over-limit, malformed or empty input is refused **within 8 ms** with a clear status (400, 413 or 422);
  no crash, no stack trace.
- A missing model, an unreachable cloud and a database outage **never block the local scan**.
- 2 and 5 parallel uploads all succeed and each response contains only its own results.
- Two low-severity findings: a hung cloud makes each scan wait **2 × the sync timeout (6 s)** (D6), and a hung
  cloud database makes the API answer after **2 × connect_timeout (10 s)** (D7). Both are bounded.

Jira sets no numeric targets. The bounds below are **proposed** and need team approval; the measurements are
reported as they are.

## 2. Environment and method

| Item | Value |
|---|---|
| Commit | `42dd7fb` (before fixes); after fixes: local `integration/s5-local` (evidence generated at `01763fd`; later commits change only docs and test fixtures) |
| Machine | Linux x86-64 container, 2 vCPU · Python 3.13.18 · SQLite 3.53.1 · PostgreSQL 16.15 (time zone Africa/Tunis) |
| Packages | Flask 3.1.3, PyMuPDF 1.28.2, scikit-learn 1.6.1, psycopg 3.3.9, Werkzeug 3.1.9 |
| Configuration | Defaults: 10 MB, 100 pages, 2,000,000 characters, sync off unless stated, risk on, model baseline-v1 |
| Command | `python -m scripts.benchmark_s5` → `docs/evidence/s5/benchmark.{md,json}` |

Upload-to-result wall time of `POST /documents`, measured in-process (Flask test client), so network time is not
included. 1 warm-up, then 10 runs per normal case (3 for limit and outage cases); median, min–max and p95 (nearest
rank; descriptive only at n = 10). Inputs are generated synthetic data plus the two acceptance PDFs. Outage cases
use local ports that refuse or never answer; no shared system was load-tested.

## 3. Results (before fixes, `42dd7fb`)

| Case | Median | Min–max | p95 | Result |
|---|---|---|---|---|
| TXT short (1 KB) | 11.1 ms | 8.0–12.2 | 12.2 | 10/10 OK |
| PDF 1 page | 5.9 ms | 5.6–6.4 | 6.4 | 10/10 OK |
| PDF 2 pages (F01, Google Docs) | 10.4 ms | 10.0–11.0 | 11.0 | 10/10 OK |
| PDF 3 pages (F02) | 7.8 ms | 7.6–8.7 | 8.7 | 10/10 OK |
| PDF 10 pages | 8.6 ms | 8.0–9.2 | 9.2 | 10/10 OK |
| PDF 100 pages (limit) | 34.7 ms | 32.8–54.4 | 54.4 | 10/10 OK |
| TXT 1.9 M characters | 2,249 ms | 2,071–2,402 | 2,402 | 10/10 OK |

| Limit / malformed case | Median | Status |
|---|---|---|
| PDF 101 pages | 2.0 ms | 400 refused |
| File 10 MB + 1 byte | 7.5 ms | 413 refused |
| TXT 2,000,001 characters | 7.6 ms | 422 refused |
| Malformed PDF | 1.4 ms | 400 refused |
| Image-only PDF (no text layer) | 2.3 ms | 422 refused (OCR out of scope) |
| Empty TXT | 1.3 ms | 400 refused |

| Reliability case | Median | Result |
|---|---|---|
| Normal (model loaded, sync off) | 10.5 ms | 10/10 OK |
| Model missing → rule fallback | 7.7 ms | 10/10 OK, fallback shown, findings kept |
| Cloud refused (port closed) | 10.9 ms | 3/3 local result, "not sent" shown |
| Cloud hung (sync timeout 3 s) | 6,024 ms | 3/3 local result after 6 s (D6) |
| Cloud API, DB refused | 1.1 ms | 503 |
| Cloud API, DB hung (connect_timeout 5 s) | 10,003 ms | 503 after 10 s (D7) |
| Cloud API, DB restored | 11.1 ms | 201 stored |
| 1 / 2 / 5 parallel uploads | 34 / 12 / 34 ms | all 200, results isolated |

After fixes (`docs/evidence/s5/after-fixes/benchmark.md`) all cases keep the same status. Latency is unchanged
within noise except the 1.9 M-character TXT, 2,249 → 2,596 ms (+15%) from the stronger secret rule.

## 4. Proposed bounds (to agree with the team)

| Bound | Proposal | Measured | Meets |
|---|---|---|---|
| Typical document (≤ 10 pages) | median < 1 s | ≤ 11 ms | yes |
| Largest accepted input | < 5 s | 2.6 s | yes |
| Rejected input | < 1 s, clear status | ≤ 8 ms | yes |
| Cloud down | local result always shown, wait ≤ 2 × sync timeout | 6 s with 3 s timeout | yes (D6) |
| Concurrency (local MVP) | 5 parallel uploads without error or mix-up | 5/5 | yes |

## 5. Defects found

| ID | Severity | Finding | Owner / status |
|---|---|---|---|
| D1 | High | Fresh install: choosing PDF redaction before `flask init-db` → HTTP 500 | Fixed: `fix/scrum-40-db-auto-init` (local) |
| D3 | Low | Cloud history timestamps follow the PostgreSQL server time zone (3 tests fail outside UTC) | Fixed: `fix/scrum-40-cloud-utc` (local), Jawed to review |
| D6 | Low | Each upload refreshes the policy *and* syncs, each with its own timeout → 6 s wait when the cloud hangs | Open: skip sync when the policy refresh just timed out (Jawed / Nour) |
| D7 | Low | When the DB hangs, storing a scan and auditing the failure each wait 5 s → 10 s | Open: audit without a second connection attempt (Nour) |

## 6. Limitations

In-process timings exclude network and browser time. One 2-vCPU machine, one run per case set. p95 at n = 10 is
the maximum, not a statistical estimate. Concurrency was tested only up to 5 local requests on the development
server, not a production WSGI server.
