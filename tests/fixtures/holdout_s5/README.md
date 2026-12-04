# Sprint 5 independent holdout (SCRUM-40)

100 fictional documents, 25 per label, written for the Sprint 5 evaluation on 4 Dec 2026 by the SCRUM-40 owner.
**Never use them for training, tuning rules or calibrating thresholds.** If tuning is ever needed, write a separate
development set and a new untouched holdout.

- File: `holdout.jsonl` (one JSON object per line: `id`, `label`, `format`, `text`)
- Labels frozen before any prediction. SHA-256 of `holdout.jsonl` at freeze time:
  `134d715354b84b3fe793e7c30fbeac948087146a7727fb436c8967090e4aef3d` (checked by `tests/unit/test_ml_holdout_s5.py`)
- Provenance: hand-written, not generated from the training templates. Checked against the synthetic train/val/test
  splits and the 40 realistic cases: 0 exact duplicates, 0 pairs at similarity >= 0.85 (highest 0.64).
- Formats: press releases, web/FAQ text, memos, e-mails, chat lines, tickets, meeting notes, config/env files,
  forms, contract clauses. 8 documents are in French, the rest in English.
- All names, companies, numbers, keys and passwords are fictional. Card `4111 1111 1111 1111` and IBAN
  `TN59 1000 6035 1835 9847 8831` are public test values. Hosts use documentation ranges (203.0.113.0/24, 10.x).

## Label rules (highest matching label wins)

| Label | Rule |
|---|---|
| Highly Confidential | Contains a usable secret: password, API key/token, private key, connection string with credentials, recovery/unseal codes, PINs, or says such material is attached. |
| Confidential | Personal data beyond work contacts (salary, health, HR/discipline, ID/passport numbers, student or credit records), financial identifiers (card, IBAN, account details), non-public financial, legal, pricing or strategy information, or an explicit CONFIDENTIAL / RESTRICTED marking. |
| Internal | Staff-only operational information (meetings, tickets, schedules, internal processes, plans), possibly with work e-mail addresses or phone numbers, and nothing from the rows above. |
| Public | Written for anyone (press, website, events, education, public notices); no contacts, personal data or secrets. Discussing security topics or data formats in general stays Public. |

These follow the dataset README priority (secrets > financial/ID/labels > contacts > nothing) and the realistic-case
convention that salaries, HR, health and non-public business terms are Confidential.
