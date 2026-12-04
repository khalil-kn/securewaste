# Sprint 5 acceptance fixtures (SCRUM-38)

All content is fictional and made for software testing. No real people, accounts or credentials.
`tests/fixtures/` is git-ignored (generated fixtures); these files are committed with `git add -f`.

| Fixture | Made with | Pages | Expected (defined before testing) |
|---|---|---|---|
| `hr_detection_test.pdf` (F01) | Google Docs export | 2 | p1: 2 e-mails, 2 phones, 1 CONFIDENTIAL label; p2: 2 e-mails (one repeats p1), 1 phone. Salary `3500 TND` must not be shown in clear (A07). |
| `multipage_test.pdf` (F02) | plain PDF | 3 | p1: nothing; p2: 1 e-mail, 1 phone; p3: 1 confidentiality label. Low risk although the label is high (risk follows findings). |
| `../image_only.pdf` (F03) | `scripts/make_fixtures.py` | 1 | no text layer: refused with HTTP 422 (NO_TEXT_LAYER, OCR out of scope), no crash. |

Malformed, encrypted, oversized, empty, wrong-type and too-many-pages inputs are generated inside
`tests/acceptance/test_s5_acceptance.py`, so nothing harmful is stored in the repository.
