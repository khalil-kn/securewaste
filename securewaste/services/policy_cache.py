"""Local cache for approved security policies."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from securewaste.core.security_policy import (
    PolicyError,
    default_policy,
    validate_envelope,
)

MAX_CACHE_BYTES = 8192


def load_cached_policy(path: Path):
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_CACHE_BYTES + 1)

        if len(data) > MAX_CACHE_BYTES:
            return None

        envelope = validate_envelope(json.loads(data))

        if envelope["version"] == 0:
            return None

        return envelope

    except (OSError, ValueError, RecursionError):
        return None


def save_cached_policy(path: Path, payload):
    envelope = validate_envelope(payload)

    if envelope["version"] == 0:
        raise PolicyError("unpublished_policy")

    previous = load_cached_policy(path)

    if previous is not None:
        if envelope["version"] < previous["version"]:
            raise PolicyError("policy_rollback")

        if envelope["version"] == previous["version"]:
            if envelope != previous:
                raise PolicyError("policy_version_conflict")

            return previous

    data = json.dumps(
        envelope,
        ensure_ascii=True,
        sort_keys=True,
    ).encode("utf-8")

    if len(data) > MAX_CACHE_BYTES:
        raise PolicyError("policy_cache_too_large")

    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, path)

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

    return envelope


def resolve_local_policy(path: Path, keywords=None):
    cached = load_cached_policy(path)

    if cached is not None:
        return cached

    return {
        "version": 0,
        "schema_version": 1,
        "policy": default_policy(keywords),
    }
