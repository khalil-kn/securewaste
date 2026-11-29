"""SCRUM-47: the paginated scan history is scoped by the authenticated credential."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from cloud_api.db import insert_scan_event
from cloud_api.tests.conftest import (
    ADMIN_EMPLOYEE_ID,
    EMPLOYEE_ID,
    OTHER_EMPLOYEE_ID,
)


@pytest.fixture(autouse=True)
def clean_events(db_connection):
    """Start every test from an empty table so counts are exact."""
    db_connection.execute("DELETE FROM scan_events")
    db_connection.commit()
    yield


def _store(
    connection,
    *,
    event_timestamp: str,
    employee_id: str | None,
    classification="Confidential",
    risk="High",
    email=2,
    phone=1,
    keyword=3,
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


def test_the_history_of_an_empty_account_is_empty(client, bearer):
    response = client.get("/api/v1/scans", headers=bearer("employee_a"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["items"] == []
    assert body["pagination"] == {"limit": 50, "offset": 0, "total": 0, "count": 0, "has_more": False}


def test_an_employee_sees_only_their_own_history(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-20T11:00:00Z", employee_id=OTHER_EMPLOYEE_ID)

    response = client.get("/api/v1/scans", headers=bearer("employee_a"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["pagination"]["total"] == 1
    assert [item["employee_id"] for item in body["items"]] == [EMPLOYEE_ID]


def test_an_employee_may_not_ask_for_another_employees_history(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=OTHER_EMPLOYEE_ID)

    response = client.get(f"/api/v1/scans?employee_id={OTHER_EMPLOYEE_ID}", headers=bearer("employee_a"))

    assert response.status_code == 403
    assert response.get_json()["error"] == "forbidden"


def test_an_employee_may_ask_for_their_own_history_by_identifier(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get(f"/api/v1/scans?employee_id={EMPLOYEE_ID}", headers=bearer("employee_a"))

    assert response.status_code == 200
    assert response.get_json()["pagination"]["total"] == 1


def test_a_security_officer_reads_every_record_but_writes_none(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-20T11:00:00Z", employee_id=OTHER_EMPLOYEE_ID)

    response = client.get("/api/v1/scans", headers=bearer("security_officer"))

    assert response.status_code == 200
    assert response.get_json()["pagination"]["total"] == 2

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


def test_an_admin_reads_every_record(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-20T11:00:00Z", employee_id=ADMIN_EMPLOYEE_ID)

    response = client.get("/api/v1/scans", headers=bearer("admin"))

    assert response.status_code == 200
    assert response.get_json()["pagination"]["total"] == 2


def test_the_history_is_paginated_newest_first(client, bearer, db_connection):
    for hour in range(5):
        _store(db_connection, event_timestamp=f"2026-11-20T{hour:02d}:00:00Z", employee_id=EMPLOYEE_ID)

    first = client.get("/api/v1/scans?limit=2", headers=bearer("employee_a"))
    second = client.get("/api/v1/scans?limit=2&offset=2", headers=bearer("employee_a"))

    assert first.status_code == 200
    first_body = first.get_json()
    assert first_body["pagination"] == {"limit": 2, "offset": 0, "total": 5, "count": 2, "has_more": True}
    timestamps = [item["timestamp"] for item in first_body["items"]]
    assert timestamps == ["2026-11-20T04:00:00+00:00", "2026-11-20T03:00:00+00:00"]

    second_body = second.get_json()
    assert second_body["pagination"]["offset"] == 2
    assert second_body["pagination"]["has_more"] is True
    assert [item["timestamp"] for item in second_body["items"]] == [
        "2026-11-20T02:00:00+00:00",
        "2026-11-20T01:00:00+00:00",
    ]

    last = client.get("/api/v1/scans?limit=2&offset=4", headers=bearer("employee_a"))
    assert last.get_json()["pagination"]["has_more"] is False


def test_an_offset_past_the_end_returns_an_empty_page(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/scans?offset=50", headers=bearer("employee_a"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["items"] == []
    assert body["pagination"]["total"] == 1
    assert body["pagination"]["count"] == 0
    assert body["pagination"]["has_more"] is False


def test_the_history_can_be_filtered_by_date_window(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-19T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-21T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get(
        "/api/v1/scans?from=2026-11-20T00:00:00Z&to=2026-11-21T00:00:00Z",
        headers=bearer("employee_a"),
    )

    assert response.status_code == 200
    body = response.get_json()
    # The lower bound is inclusive, the upper bound is exclusive.
    assert [item["timestamp"] for item in body["items"]] == ["2026-11-20T10:00:00+00:00"]
    assert body["pagination"]["total"] == 1


def test_an_invalid_query_is_refused(client, bearer):
    invalid_queries = (
        "limit=0",
        "limit=201",
        "limit=abc",
        "offset=-1",
        "from=2026-11-20",
        "employee_id=nope",
        "from=2026-11-21&to=2026-11-20",
    )
    for query in invalid_queries:
        response = client.get(f"/api/v1/scans?{query}", headers=bearer("employee_a"))
        assert response.status_code == 400, query
        assert response.get_json()["error"] == "invalid_request", query


def test_the_history_requires_authentication(client):
    response = client.get("/api/v1/scans")

    assert response.status_code == 401


def test_the_history_is_not_served_when_the_database_is_offline(client, bearer, app):
    app.config["CLOUD_DATABASE_URL"] = "postgresql://postgres:postgres@127.0.0.1:1/unreachable"

    response = client.get("/api/v1/scans", headers=bearer("employee_a"))

    assert response.status_code == 503
    assert response.get_json()["error"] == "database_unavailable"


def test_the_history_only_returns_approved_metadata(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/scans", headers=bearer("employee_a"))

    item = response.get_json()["items"][0]
    assert set(item) == {"event_id", "timestamp", "classification", "risk", "employee_id", "counts"}
    assert set(item["counts"]) == {"email", "phone", "keyword"}
    serialized = response.get_data(as_text=True)
    for forbidden in ("document", "filename", "snippet", "value", "text"):
        assert forbidden not in serialized.lower()


def test_the_single_event_endpoint_still_works(client, bearer, db_connection):
    stored = _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get(f"/api/v1/scans/{stored['event_id']}", headers=bearer("employee_a"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["event_id"] == str(stored["event_id"])
    assert body["classification"] == "Confidential"
    assert body["risk"] == "High"
    assert body["counts"] == {"email": 2, "phone": 1, "keyword": 3}
    assert body["received_at"] is not None


def test_the_single_event_endpoint_keeps_the_unknown_event_as_not_found(client, bearer):
    response = client.get(f"/api/v1/scans/{uuid.uuid4()}", headers=bearer("employee_a"))

    assert response.status_code == 404


def test_legacy_rows_without_an_owner_stay_hidden_from_employees(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=None)

    employee_view = client.get("/api/v1/scans", headers=bearer("employee_a"))
    officer_view = client.get("/api/v1/scans", headers=bearer("security_officer"))

    assert employee_view.get_json()["pagination"]["total"] == 0
    assert officer_view.get_json()["pagination"]["total"] == 1


def test_the_security_officer_scope_reports_every_authorized_record(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)

    response = client.get("/api/v1/scans", headers=bearer("security_officer"))

    assert response.get_json()["scope"] == {"type": "all_authorized"}
    assert client.get("/api/v1/scans", headers=bearer("employee_a")).get_json()["scope"] == {
        "type": "employees",
        "employee_ids": [EMPLOYEE_ID],
    }


def test_the_officer_may_filter_the_history_by_employee(client, bearer, db_connection):
    _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
    _store(db_connection, event_timestamp="2026-11-20T11:00:00Z", employee_id=OTHER_EMPLOYEE_ID)

    response = client.get(f"/api/v1/scans?employee_id={OTHER_EMPLOYEE_ID}", headers=bearer("security_officer"))

    assert response.status_code == 200
    body = response.get_json()
    assert body["pagination"]["total"] == 1
    assert body["items"][0]["employee_id"] == OTHER_EMPLOYEE_ID


def test_the_history_is_ordered_stably_when_timestamps_are_equal(client, bearer, db_connection):
    ids = []
    for _ in range(3):
        stored = _store(db_connection, event_timestamp="2026-11-20T10:00:00Z", employee_id=EMPLOYEE_ID)
        ids.append(str(stored["event_id"]))

    response = client.get("/api/v1/scans", headers=bearer("employee_a"))

    returned = [item["event_id"] for item in response.get_json()["items"]]
    assert returned == sorted(ids, reverse=True)
    assert datetime.fromisoformat(response.get_json()["items"][0]["timestamp"]).tzinfo is UTC
