"""Read-only client for the cloud metadata API, used by the dashboard and history pages (SCRUM-32/33).

The caller's own bearer token is sent; the cloud derives the scope from it (ADR-0012). Responses carry
approved metadata only. The token is never logged and never put in a URL.
"""

from __future__ import annotations

import json
import logging
from urllib import error, request
from urllib.parse import urlencode

log = logging.getLogger(__name__)


class CloudError(Exception):
    """kind: not_configured | unauthorized | forbidden | not_found | invalid | unavailable."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def get_json(config, token: str, path: str, params: dict | None = None) -> dict:
    base = config["CLOUD_API_URL"]
    if not base:
        raise CloudError("not_configured")
    query = urlencode({k: v for k, v in (params or {}).items() if v not in (None, "")})
    req = request.Request(  # noqa: S310 - URL comes from operator config, not from the user
        f"{base}{path}{'?' + query if query else ''}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with request.urlopen(req, timeout=config["SYNC_TIMEOUT_SECONDS"]) as resp:  # noqa: S310
            return json.loads(resp.read())
    except error.HTTPError as exc:
        kinds = {400: "invalid", 401: "unauthorized", 403: "forbidden", 404: "not_found"}
        raise CloudError(kinds.get(exc.code, "unavailable")) from None
    except (error.URLError, TimeoutError, OSError, ValueError):
        # ValueError covers a non-JSON body: treat as unavailable, never echo it.
        log.warning("cloud API unavailable for %s", path)
        raise CloudError("unavailable") from None
