# Demo runbook (synthetic data only)

## Setup (once)
```bash
python -m venv .venv && source .venv/Scripts/activate
pip install -r requirements-dev.txt        # Python 3.12 as in CI
docker run -d --name sw-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=securewaste_cloud -p 5432:5432 postgres:16-alpine
export SECUREWASTE_SECRET_KEY=<random> SECUREWASTE_HMAC_KEY=<random>
export CLOUD_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/securewaste_cloud
docker exec -i sw-pg psql -U postgres -d securewaste_cloud < cloud_api/schema.sql
python scripts/manage_credentials.py bootstrap --confirm-bootstrap   # needs a real terminal; prints the admin token once
python -m cloud_api                                                  # :5001
```
Create the other roles with the admin token: `POST /api/v1/employees {"role":"employee"}` and
`{"role":"security_officer"}`, then `POST /api/v1/employees/<id>/credentials {"ttl_seconds":604800}`.

Local app (employee token in `CLOUD_API_TOKEN`):
```bash
export SYNC_ENABLED=true CLOUD_API_URL=http://127.0.0.1:5001 CLOUD_API_TOKEN=<employee token>
flask --app securewaste init-db      # required once, otherwise /documents returns 500
flask --app securewaste run          # :5000
```
Reset between rehearsals: drop and recreate the Postgres database, re-apply the schema, re-bootstrap.
Cloud tests write to the same database, so use a separate one for the demo.

## Synthetic document
```
CONFIDENTIAL - FICTIONAL DEMO DOCUMENT
Customer: Alex Example
Email: alex@example.invalid
Phone: +216 20 000 000
Card: 4111 1111 1111 1111
IBAN: GB82 WEST 1234 5698 7654 32
Salary: 2500 TND (fictional)
```

## Flow and expected results
1. `/detect`: choose the file, Scan. Expect 5 findings, all masked; tiles 5 / 5 / email 1 / phone 1 / keyword 0 / other 3.
2. Classification card: Confidential, "Human review required" (low ML confidence 38%), separate from the risk card.
3. Risk card: Critical 94/100 with itemised reasons; note it is based on findings, not on the classification.
4. Cloud sync card: Stored. Only ID, timestamp, classification, risk level, counts are sent.
5. `/signin` as Employee: history lists the scan as Confidential, Risk High (cloud has no Critical), counts 1/1/0.
6. Sign out, sign in as Security Officer: overview counts reconcile with the classification split; open Audit log.
7. Sign in as Admin: overview and Security administration; no audit view.
8. Optional failure demo: stop `python -m cloud_api`, rescan: "Unreachable, local results are unaffected".

State the limitations from `acceptance-checklist.md` before questions.
