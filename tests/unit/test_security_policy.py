import pytest

from securewaste.core.extraction import PageText
from securewaste.core.security_policy import (
    PolicyError,
    default_policy,
    policy_ruleset_version,
    validate_policy,
)
from securewaste.services.detect_service import detect_pages
from securewaste.services.policy_cache import (
    resolve_local_policy,
    save_cached_policy,
)


def envelope(version=1, keywords=None):
    return {
        "version": version,
        "schema_version": 1,
        "policy": default_policy(keywords),
    }


def test_valid_policy():
    policy = default_policy(["restricted"])
    assert validate_policy(policy) == policy


@pytest.mark.parametrize(
    "category",
    ["email", "phone", "secret", "iban", "payment_card"],
)
def test_mandatory_category_cannot_be_disabled(category):
    policy = default_policy()
    policy["categories"].remove(category)
    del policy["recommendations"][category]

    with pytest.raises(PolicyError):
        validate_policy(policy)


def test_duplicate_keywords_rejected():
    with pytest.raises(PolicyError):
        validate_policy(default_policy(["Salary", "salary"]))


def test_regex_keyword_rejected():
    with pytest.raises(PolicyError):
        validate_policy(default_policy([".*"]))


def test_risk_threshold_not_configurable():
    policy = default_policy()
    policy["risk_threshold"] = 0

    with pytest.raises(PolicyError):
        validate_policy(policy)


def test_offline_defaults(tmp_path):
    path = tmp_path / "policy.json"
    result = resolve_local_policy(path, ["salary"])

    assert result["version"] == 0
    assert result["policy"]["keywords"] == ["salary"]


def test_offline_approved_policy(tmp_path):
    path = tmp_path / "policy.json"
    approved = envelope(1, ["restricted"])

    save_cached_policy(path, approved)

    assert resolve_local_policy(path) == approved


def test_policy_rollback_rejected(tmp_path):
    path = tmp_path / "policy.json"
    save_cached_policy(path, envelope(2))

    with pytest.raises(PolicyError):
        save_cached_policy(path, envelope(1))


def test_conflicting_version_rejected(tmp_path):
    path = tmp_path / "policy.json"
    save_cached_policy(path, envelope(1, ["salary"]))

    with pytest.raises(PolicyError):
        save_cached_policy(path, envelope(1, ["restricted"]))


def test_corrupted_cache_fallback(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text("invalid JSON", encoding="utf-8")

    assert resolve_local_policy(path)["version"] == 0


def test_policy_fingerprint_changes():
    first = policy_ruleset_version(envelope(1), 0.3)
    second = policy_ruleset_version(envelope(2), 0.3)

    assert first != second


def test_policy_keywords_and_recommendations_applied():
    policy = default_policy(["restricted"])
    policy["recommendations"]["keyword"] = "Review before sharing."

    findings = detect_pages(
        [PageText(page_number=1, text="restricted salary")],
        ["salary"],
        0.3,
        b"synthetic-test-key",
        policy=policy,
    )

    keywords = [finding for finding in findings if finding.category.value == "keyword"]

    assert len(keywords) == 1
    assert keywords[0].recommendation == "Review before sharing."


def test_disabled_category_not_reported():
    policy = default_policy()
    policy["categories"].remove("confidentiality_label")
    del policy["recommendations"]["confidentiality_label"]

    findings = detect_pages(
        [
            PageText(
                page_number=1,
                text="CONFIDENTIAL alice@example.com",
            )
        ],
        [],
        0.3,
        b"synthetic-test-key",
        policy=policy,
    )

    categories = {finding.category.value for finding in findings}

    assert "email" in categories
    assert "confidentiality_label" not in categories
    assert all("alice@example.com" not in finding.context for finding in findings)
