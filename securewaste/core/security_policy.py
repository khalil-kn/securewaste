"""Shared security policy validation for SCRUM-35."""

from __future__ import annotations

import json
import re

from securewaste.core.detection.catalogue import CATALOGUE, Category

SCHEMA_VERSION = 1
MAX_KEYWORDS = 50
MAX_KEYWORD_LENGTH = 64
MAX_POLICY_BYTES = 6000

SUPPORTED_CATEGORIES = (
    "email",
    "phone",
    "payment_card",
    "iban",
    "secret",
    "confidentiality_label",
    "keyword",
)

MANDATORY_CATEGORIES = frozenset({"email", "phone", "payment_card", "iban", "secret"})

CLASSIFICATION_LABELS = (
    "Public",
    "Internal",
    "Confidential",
    "Highly Confidential",
)


class PolicyError(ValueError):
    """Policy rejected without exposing supplied values."""


def default_policy(keywords=None):
    return {
        "categories": list(SUPPORTED_CATEGORIES),
        "keywords": list(keywords or []),
        "recommendations": {
            category: CATALOGUE[Category(category)].recommendation for category in SUPPORTED_CATEGORIES
        },
    }


def validate_policy(payload):
    if not isinstance(payload, dict):
        raise PolicyError("invalid_policy")

    if set(payload) != {
        "categories",
        "keywords",
        "recommendations",
    }:
        raise PolicyError("invalid_policy_fields")

    categories = payload["categories"]

    if not isinstance(categories, list) or not categories:
        raise PolicyError("invalid_categories")

    if len(categories) > len(SUPPORTED_CATEGORIES):
        raise PolicyError("invalid_categories")

    if any(not isinstance(category, str) or category not in SUPPORTED_CATEGORIES for category in categories):
        raise PolicyError("unsupported_category")

    if len(set(categories)) != len(categories):
        raise PolicyError("duplicate_category")

    if not MANDATORY_CATEGORIES.issubset(categories):
        raise PolicyError("mandatory_category_missing")

    keywords = payload["keywords"]

    if not isinstance(keywords, list):
        raise PolicyError("invalid_keywords")

    if len(keywords) > MAX_KEYWORDS:
        raise PolicyError("too_many_keywords")

    normalized = []

    for keyword in keywords:
        if not isinstance(keyword, str):
            raise PolicyError("invalid_keyword")

        keyword = keyword.strip()

        if not 1 <= len(keyword) <= MAX_KEYWORD_LENGTH:
            raise PolicyError("invalid_keyword_length")

        if not re.fullmatch(r"[\w][\w .-]*", keyword):
            raise PolicyError("invalid_keyword")

        normalized.append(keyword)

    if len({word.casefold() for word in normalized}) != len(normalized):
        raise PolicyError("duplicate_keyword")

    if normalized and "keyword" not in categories:
        raise PolicyError("keyword_category_disabled")

    recommendations = payload["recommendations"]

    if not isinstance(recommendations, dict):
        raise PolicyError("invalid_recommendations")

    if set(recommendations) != set(categories):
        raise PolicyError("invalid_recommendation_categories")

    clean_recommendations = {}

    for category, recommendation in recommendations.items():
        if not isinstance(recommendation, str):
            raise PolicyError("invalid_recommendation")

        recommendation = recommendation.strip()

        if not 1 <= len(recommendation) <= 300:
            raise PolicyError("invalid_recommendation_length")

        if not recommendation.isprintable():
            raise PolicyError("invalid_recommendation")

        if any(char in recommendation for char in "<>"):
            raise PolicyError("invalid_recommendation")

        clean_recommendations[category] = recommendation

    result = {
        "categories": [category for category in SUPPORTED_CATEGORIES if category in categories],
        "keywords": normalized,
        "recommendations": clean_recommendations,
    }

    if len(json.dumps(result, ensure_ascii=True).encode()) > MAX_POLICY_BYTES:
        raise PolicyError("policy_too_large")

    return result


def validate_envelope(payload):
    if not isinstance(payload, dict):
        raise PolicyError("invalid_policy_envelope")

    if set(payload) != {"version", "schema_version", "policy"}:
        raise PolicyError("invalid_envelope_fields")

    version = payload["version"]

    if type(version) is not int or not 0 <= version <= 2147483647:
        raise PolicyError("invalid_policy_version")

    schema_version = payload["schema_version"]

    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise PolicyError("unsupported_schema_version")

    return {
        "version": version,
        "schema_version": schema_version,
        "policy": validate_policy(payload["policy"]),
    }


def policy_ruleset_version(envelope, min_confidence):
    """Identify the effective rules used during a scan."""
    import hashlib

    from securewaste.core.detection.catalogue import RULESET_VERSION

    data = json.dumps(
        {
            "envelope": envelope,
            "min_confidence": min_confidence,
        },
        sort_keys=True,
        ensure_ascii=True,
    ).encode("utf-8")

    fingerprint = hashlib.sha256(data).hexdigest()

    return f"{RULESET_VERSION}:policy:{envelope['version']}:{fingerprint}"
