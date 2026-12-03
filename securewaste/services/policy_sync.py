"""Retrieve approved policies without transmitting document content."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from threading import Lock
from urllib import error, request

from securewaste.core.security_policy import validate_envelope
from securewaste.services.policy_cache import (
    resolve_local_policy,
    save_cached_policy,
)
from securewaste.services.sync_service import _opener, _url_is_safe

MAX_RESPONSE_BYTES = 8192
_policy_lock = Lock()


def policy_cache_path(config):
    origin = config.get("CLOUD_API_URL", "").rstrip("/")
    namespace = hashlib.sha256(origin.encode()).hexdigest()

    return Path(config["DATABASE_PATH"]).parent / "policies" / f"{namespace}.json"


def refresh_policy(config):
    path = policy_cache_path(config)

    with _policy_lock:
        fallback = resolve_local_policy(
            path,
            config.get("KEYWORDS", []),
        )

        url = config.get("CLOUD_API_URL", "").rstrip("/")
        token = config.get("CLOUD_API_TOKEN")

        if not config.get("SYNC_ENABLED"):
            return fallback

        if not url or not token or not _url_is_safe(url):
            return fallback

        try:
            http_request = request.Request(  # noqa: S310
                f"{url}/api/v1/policy",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                method="GET",
            )

            with _opener.open(  # noqa: S310
                http_request,
                timeout=config.get("SYNC_TIMEOUT_SECONDS", 3),
            ) as response:
                if response.status != 200:
                    return fallback

                data = response.read(MAX_RESPONSE_BYTES + 1)

            if len(data) > MAX_RESPONSE_BYTES:
                return fallback

            envelope = validate_envelope(json.loads(data))

            if envelope["version"] == 0:
                return fallback

            return save_cached_policy(path, envelope)

        except (error.URLError, OSError, ValueError, RecursionError):
            return fallback
