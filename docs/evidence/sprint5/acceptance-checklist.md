# Sprint 5 browser acceptance checklist (W1-W3)

Run on `main` @ 42dd7fb plus the uncommitted template fixes listed below. Synthetic data only.
Real stack: local Flask app (:5000, sync on) -> cloud API (:5001) -> PostgreSQL 16, three real
credentials issued through the credential API (admin bootstrap, then employee and security officer).
Screenshots: `screens/`. Headless Chromium, 1280x800 and 375x812, dark and light themes.

## Automated results
| Suite | Result |
|---|---|
| `pytest tests` (unit, security, integration) | all passed |
| `pytest cloud_api` (PostgreSQL 16) | all passed |

Environment note: local run used Python 3.14 with unpinned numpy and scikit-learn (the pinned
versions have no 3.14 wheels), so the ML model loads with an `InconsistentVersionWarning`. CI uses 3.12 with the pinned versions.
Re-run CI before release.

## W1 Integration
| Check | Result |
|---|---|
| Local scan of synthetic TXT: masked values, masked context, explanations | Pass (03-results, 04-results-fixed) |
| Classification (Confidential, human review required) shown separately from risk (Critical 94/100) | Pass |
| Sync status shown, then record appears in employee history and officer overview | Pass |
| Dashboard figures come from the API (no hardcoded data in app pages) | Pass |
| Legacy scan without risk renders "Not rated" | Pass (13-employee-history) |
| Duplicate event_id | API returns 409; the app maps it to "already stored" |

## W2 Permissions and failure states
| Check | Result |
|---|---|
| Employee: lands on own history; /admin /audit /security give 403 "Not permitted" | Pass |
| Employee cannot open another employee's or an ownerless scan by id: 404, no leak | Pass |
| Security Officer: overview and audit; /security and /history give 403 | Pass |
| Admin: overview and security administration; audit view not offered | Pass |
| Bad token / bad format: clear inline error, no session | Pass (20-bad-token) |
| Cloud down: scan sync shows "Unreachable, local results unaffected"; sign-in says cloud unreachable | Pass (22, 23) |
| PostgreSQL down mid-session: 503 "Cloud API unavailable" with Retry | Pass (24) |
| API 500 on sync / sign-in; garbage 200 body; 401 mid-flow; 403; timeout (about 12 s to fail) | Pass, clear messages (25) |
| Empty state (employee with no scans) | Pass (21); copy improved |
| Mobile 375px: no horizontal overflow (scripted) | Pass; screenshots 30, 31 not yet reviewed by eye |
| Keyboard: logical tab order, visible focus, labels, one h1 per page, lang=en | Pass |
| Contrast (scripted, 4.5:1 text, 3:1 large) on 4 pages x 2 themes x 2 widths | Pass; scripted check ignores gradients, review by eye if challenged |

## W3 Defects found and fixed (uncommitted, templates only)
1. Home page said "Upload arrives in Milestone 1, the dashboard in Milestone 3" and offered "in a PDF" only. Replaced.
2. Results button "Scan another PDF" -> "Scan another document" (TXT is supported).
3. Results summary showed 5 findings but only email/phone/keyword tiles. Added "Other occurrences" so the tiles reconcile.
4. Cloud tables showed Risk "High" for a locally Critical scan with no explanation. Added a visible footnote (three counts, three risk levels, Not rated).
5. Sign-in preview panel labelled "sample data" -> "illustration, not real data".
6. Dashboard layout had no skip link (CSS already existed). Added.
7. Empty-state text no longer claims a filter when none is set.
8. Upload page: the "Manage retained documents" button was inside the `<title>` block (markup leaked into the tab title, button never shown). Title fixed, button restored.
9. One shared navigation rail (`_nav.html`) on local and dashboard pages: local tools, a separator, then the cloud items for the signed-in role, the role label and Sign out. Signed-out visitors see a Sign in link. Checked as Anonymous, Admin, Security Officer and Employee on both page types (screenshots 50, 51, 52), including Sign out from a local page.
10. Rail: pinned to the viewport on desktop (Sign out was below the fold), compact top bar on mobile (it stretched), 44px items on mobile so eight items fit at 375px.

## Known limitations and deferred (state these in the demo)
- Cloud risk contract has three levels; Critical is sent as High, Informational as Low. Changing it needs a cloud schema and contract change, out of sprint scope.
- Cloud keeps only email, phone and keyword counts; card, IBAN, secret and label counts stay local.
- The local app pages (`base.html`) still have no skip link; its CSS lives in `dash.css`. Deferred.
- Sign-in reports an API 5xx as "could not be reached" (same text as an outage).
- Local app has no authentication of its own; it is a single-user local tool by design.
- Not run: real-device mobile, screen reader, Firefox and Safari. Pages were driven in headless Chromium only.
- No automated browser (Playwright) suite exists; evidence is this manual checklist plus screenshots.
- Jira updates, PR, CI run and Yosr's screenshot hand-off are not done yet.

## Clean-database rehearsal (runbook steps 1-8)
Fresh PostgreSQL database, fresh local SQLite file, newly bootstrapped admin and newly issued employee and officer credentials. Screenshots: `screens/rehearsal-*.png`.

| Step | Expected | Result |
|---|---|---|
| 1 Scan synthetic TXT | 5 findings masked; tiles 5/5/1/1/0/3; no raw values on the page | Pass |
| 2 Classification | Confidential, human review required | Pass |
| 3 Risk | Critical 94/100, "based only on the findings" | Pass |
| 4 Sync | Stored | Pass |
| 5 Employee history | 1 scan, Confidential, High, counts 1/1/0 | Pass |
| 6 Officer | Overview 1 scan, Confidential 100%, High 1; audit log opens, no tokens shown | Pass |
| 7 Admin | Overview 1 scan; Security administration opens; audit view 403 | Pass |
| 8 Outage | Local results still shown; sync "Unreachable, local results are unaffected" | Pass |

Rehearsal found no new defects. Step 8 leaves a local scan that the cloud never received, so reset both databases before the real demo.
Limit: one full run from clean. A second run from clean was not repeated.
