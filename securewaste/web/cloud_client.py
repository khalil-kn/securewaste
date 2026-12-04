"""Read-only client for the cloud metadata API, used by the dashboard and history pages (SCRUM-32/33).

The caller's own bearer token is sent; the cloud derives the scope from it (ADR-0012). Responses carry
approved metadata only. The token is never logged and never put in a URL.
"""

from __future__ import annotations

import json
import logging
import re
from urllib import error, request
from urllib.parse import urlencode

from securewaste.services.sync_service import _NoRedirect, _url_is_safe

log = logging.getLogger(__name__)
_opener = request.build_opener(_NoRedirect)
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class CloudError(Exception):
    """kind: not_configured | unauthorized | forbidden | not_found | conflict | invalid | unavailable.

    `code` is the API's short error code (for example "administrator_lockout") when it has the expected
    shape. Nothing else from an error body is ever kept, so it cannot carry data into a page or a log.
    """

    def __init__(self, kind: str, code: str | None = None):
        super().__init__(kind)
        self.kind = kind
        self.code = code


_CODE = re.compile(r"[a-z][a-z_]{0,63}")
_KINDS = {400: "invalid", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict", 415: "invalid"}


def _error_code(exc: error.HTTPError) -> str | None:
    try:
        value = json.loads(exc.read(4096)).get("error")
    except (ValueError, AttributeError, OSError):
        return None
    return value if isinstance(value, str) and _CODE.fullmatch(value) else None


def get_json(config, token: str, path: str, params: dict | None = None) -> dict:
    return request_json(config, token, "GET", path, params)


def request_json(config, token: str, method: str, path: str, params: dict | None = None, body: dict | None = None):
    """Call the cloud API as the signed-in user. Bodies are JSON; the token only travels in the header."""
    base = config["CLOUD_API_URL"]
    if not base or not _url_is_safe(base):
        raise CloudError("not_configured")
    query = urlencode({k: v for k, v in (params or {}).items() if v not in (None, "")})
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = request.Request(  # noqa: S310 - URL comes from operator config, not from the user
        f"{base}{path}{'?' + query if query else ''}", data=data, method=method, headers=headers
    )
    try:
        with _opener.open(req, timeout=config["SYNC_TIMEOUT_SECONDS"]) as resp:  # noqa: S310
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise CloudError("unavailable")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise CloudError("unavailable")
            return result
    except error.HTTPError as exc:
        raise CloudError(_KINDS.get(exc.code, "unavailable"), _error_code(exc)) from None
    except (error.URLError, TimeoutError, OSError, ValueError):
        # ValueError covers a non-JSON body: treat as unavailable, never echo it.
        log.warning("cloud API unavailable for %s", path)
        raise CloudError("unavailable") from None
