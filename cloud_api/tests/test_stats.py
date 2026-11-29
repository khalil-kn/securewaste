"""SCRUM-47: the aggregate statistics are scoped by the authenticated credential."""

from __future__ import annotations

import uuid
from datetime import datetime

import pytest

from cloud_api.db import insert_scan_event
from cloud_api.tests.conftest import EMPLOYEE_ID, OTHER_EMPLOYEE_ID


@pytest.fixture(autouse=True)
def clean_events(db_connection):
    """Start every test from an empty table so the aggregates are exact."""
    db_connection.execute("DELETE FROM scan_events")
    db_connection.commit()
    yield


def _store(
    connection,
    *,
    event_timestamp: str,
    employee_id: str | None,
    classification: str = "Confidential",
    risk: str | None = "High",
    email: int = 2,
    phone: int = 1,
    keyword: int = 3,
):
    return insert_scan_event(
        connection,
        event_id=str(uuid.uuid4()),
        event_timestamp=datetime.fromisoformat(event_timestamp),
        classification=classification,
        risk=risk,
        email_count=email,
        phone_count=phone,
        keyword_count=keyword,
        employee_id=employee_id,
    )


def test_the_statistics_of_an_empty_account_are_zero(client, bearer):
    response = client.get("/api/v1/stats", headers=bearer("admin"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["totals"] == {"scans": 0, "email": 0, "phone": 0, "keyword": 0}
    assert body["by_classification"] == {}
    assert body["by_risk"] == {}


def test_the_statistics_of_an_admin_match_the_authorized_records(client, bearer, db_connection):
    _store(
        db_connection,
        event_timestamp="2026-11-20T10:00:00Z",
        employee_id=EMPLOYEE_ID,
        classification="Confidential",
        risk="High",
        email=2,
        phone=1,
        keyword=3,
    )
    _store(
        db_connection,
        event_timestamp="2026-11-21T10:00:00Z",
        employee_id=OTHER_EMPLOYEE_ID,
        classification="Internal",
        risk="Low",
        email=5,
        phone=4,
        keyword=0,
    )
    _store(
        db_connection,
        event_timestamp="2026-11-22T10:00:00Z",
        employee_id=EMPLOYEE_ID,
        classification="Confidential",
        risk=None,
        email=1,
        phone=0,
        keyword=2,
    )

    response = client.get("/api/v1/stats", headers=bearer("admin"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["totals"] == {"scans": 3, "email": 8, "phone": 5, "keyword": 5}
    assert body["by_classification"] == {"Confidential": 2, "Internal": 1}
    # A record without a risk is counted as unrated; no risk is invented for it.
    assert body["by_risk"] == {"High": 1, "Low": 1, "unrated": 1}


def test_the_statistics_match_the_paginated_history(client, bearer, db_connection):
    for hour in range(4):
        _store(db_connection, event_timestamp=f"2026-11-20T{hour:02d}:00:00Z", employee_id=EMPLOYEE_ID)

    stats = client.get("/api/v1/stats", headers=bearer("admin")).get_json()
    history = client.get("/api/v1/scans?limit=200", headers=bearer("admin")).get_json()

    assert stats["totals"]["scans"] == history["pagination"]["total"]
    assert stats["totals"]["email"] == sum(item["counts"]["email"] for item in history["items"])
    assert stats["totals"]["phone"] == sum(item["counts"]["phone"] for item in history["items"])
    assert stats["totals"]["keyword"] == sum(item["counts"]["keyword"] for item in history["items"])


def test_an_employee_may_not_read_the_aggregate_statistics(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/stats", headers=bearer("employee_a"))

    assert response.status_code == 403
    assert response.get_json()["error"] == "forbidden"


def test_a_security_officer_reads_the_statistics_without_being_able_to_write(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/stats", headers=bearer("security_officer"))

    assert response.status_code == 200
    assert response.get_json()["totals"]["scans"] == 1

    write = client.post(
        "/api/v1/scans",
        json={
            "event_id": str(uuid.uuid4()),
            "timestamp": "2026-11-20T12:00:00Z",
            "classification": "Internal",
            "counts": {"email": 0, "phone": 0, "keyword": 0},
        },
        headers=bearer("security_officer"),
    )
    assert write.status_code == 403


def test_an_employee_may_not_ask_for_another_employees_statistics(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=OTHER_EMPLOYEE_ID)

    response = client.get(f"/api/v1/stats?employee_id={OTHER_EMPLOYEE_ID}", headers=bearer("employee_a"))

    assert response.status_code == 403


def test_the_statistics_can_be_narrowed_to_one_employee(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID, email=2)
    _store(db_connection, event_timestamp="2026-11-20T11:00:00Z", employee_id=OTHER_EMPLOYEE_ID, email=9)

    response = client.get(f"/api/v1/stats?employee_id={EMPLOYEE_ID}", headers=bearer("admin"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["totals"]["scans"] == 1
    assert body["totals"]["email"] == 2
    assert body["filters"]["employee_id"] == EMPLOYEE_ID


def test_the_statistics_can_be_filtered_by_date_window(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-19T10:00:00Z", employee_id=EMPLOYEE_ID, email=1)
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID, email=2)
    _store(db_connection, event_timestamp="2026-11-21T10:00:00Z", employee_id=EMPLOYEE_ID, email=4)

    response = client.get(
        "/api/v1/stats?from=2026-11-20T00:00:00Z&to=2026-11-21T00:00:00Z",
        headers=bearer("admin"),
    )

    assert response.status_code == 200
    body = response.get_json()
    assert body["totals"]["scans"] == 1
    assert body["totals"]["email"] == 2


def test_an_invalid_statistics_query_is_refused(client, bearer):
    for query in ("from=2026-11-20", "employee_id=nope", "from=2026-11-21&to=2026-11-20"):
        response = client.get(f"/api/v1/stats?{query}", headers=bearer("admin"))
        assert response.status_code == 400, query
        assert response.get_json()["error"] == "invalid_request", query


def test_the_statistics_require_authentication(client):
    response = client.get("/api/v1/stats")

    assert response.status_code == 401


def test_the_statistics_are_not_served_when_the_database_is_offline(client, bearer, app):
    app.config["CLOUD_DATABASE_URL"] = "postgresql://postgres:postgres@127.0.0.1:1/unreachable"

    response = client.get("/api/v1/stats", headers=bearer("admin"))

    assert response.status_code == 503
    assert response.get_json()["error"] == "database_unavailable"


def test_the_statistics_only_return_aggregate_numbers(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/stats", headers=bearer("admin"))

    body = response.get_json()
    assert set(body) == {"totals", "by_classification", "by_risk", "filters", "scope"}
    assert set(body["totals"]) == {"scans", "email", "phone", "keyword"}
    serialized = response.get_data(as_text=True)
    for forbidden in ("document", "filename", "snippet", "value", "text"):
        assert forbidden not in serialized.lower()


def test_legacy_rows_without_an_owner_count_for_privileged_readers_only(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=None, email=3)

    employee_view = client.get("/api/v1/stats", headers=bearer("employee_a"))
    officer_view = client.get("/api/v1/stats", headers=bearer("security_officer"))

    assert employee_view.status_code == 403
    assert officer_view.get_json()["totals"]["scans"] == 1
    assert officer_view.get_json()["totals"]["email"] == 3
