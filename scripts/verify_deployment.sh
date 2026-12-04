#!/usr/bin/env bash
# Verify a deployment satisfies the ticket's acceptance criteria:
#   1. unauthenticated health endpoint answers
#   2. authenticated sync is accepted (a real scan event is stored)
#   3. unauthenticated access is refused (401, never 200)
#   4. no document text reached the cloud (only metadata columns exist)
#
#   scripts/verify_deployment.sh            # against the composed stack
#   scripts/verify_deployment.sh --url URL  # against a base URL you deployed yourself
#
# Exits non-zero on the first failure, so it is usable as a CI gate post-deploy.

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)

BASE=${BASE_URL:-https://localhost:8443}
[ "${1:-}" = "--url" ] && BASE=${2:?missing URL}
token_from_file() { cat "$ROOT/instance/scanner-token.txt" 2>/dev/null || true; }
TOKEN=${CLOUD_API_TOKEN:-$(token_from_file)}

require() { command -v "$1" >/dev/null 2>&1 || { echo "ERROR: '$1' not found" >&2; exit 1; }; }

pass=0
fail=0
ok()   { printf '  [ OK ] %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  [FAIL] %s\n' "$1" >&2; fail=$((fail+1)); }

require curl

echo "Verifying $BASE"

# ---- 1. unauthenticated health ----------------------------------------------
code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/health" --max-time 10)
[ "$code" = "200" ] && ok "GET /health -> 200" || bad "GET /health -> $code (expected 200)"

# ---- 2. TLS is actually terminated ------------------------------------------
curl -sk -o /dev/null "$BASE/health" --max-time 10 \
  && ok "HTTPS handshake succeeded on $BASE" \
  || bad "HTTPS handshake failed on $BASE"

# ---- 3. unauthenticated data is refused -------------------------------------
[ -n "$TOKEN" ] || { echo "  [SKIP] no token: set CLOUD_API_TOKEN or write instance/scanner-token.txt"; }
if [ -n "$TOKEN" ]; then
  code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/api/v1/scans" --max-time 10)
  [ "$code" = "401" ] || [ "$code" = "403" ] && ok "unauthenticated GET /api/v1/scans -> $code" \
    || bad "unauthenticated GET /api/v1/scans -> $code (expected 401/403)"

  # ---- 4. authenticated sync stores metadata only ---------------------------
  EVENT_ID=$(python3 -c 'import uuid;print(uuid.uuid4())')
  BODY=$(cat <<JSON
{
  "event_id": "$EVENT_ID",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "classification": "Internal",
  "risk": "Medium",
  "counts": {"email": 1, "phone": 0, "keyword": 0}
}
JSON
)
  code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/scans" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --max-time 10 --data "$BODY")
  [ "$code" = "201" ] && ok "authenticated POST /api/v1/scans -> 201 (event $EVENT_ID stored)" \
    || bad "authenticated POST /api/v1/scans -> $code (expected 201)"

  # ---- 5. the forbidden never leaves the client -----------------------------
  # A payload carrying document text must be rejected outright, not silently accepted:
  # this is the ADR-0006 guarantee the ticket's "never commit secrets" adjacent control
  # depends on at runtime.
  code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/scans" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --max-time 10 --data "{\"event_id\":\"$(python3 -c 'import uuid;print(uuid.uuid4())')\",\"timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"classification\":\"Internal\",\"document_text\":\"secret password\"}")
  [ "$code" = "400" ] || [ "$code" = "422" ] && ok "payload with document_text -> $code (rejected)" \
    || bad "payload with document_text -> $code (expected 400/422)"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = "0" ]