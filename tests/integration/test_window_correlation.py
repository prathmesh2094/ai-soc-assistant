import pytest
import json

from unittest.mock import patch
from sqlalchemy.orm import Session

from app.tools.security_tools import (
    get_incident_context,
    get_incident_statistics,
    search_ip_history,
)
from datetime import datetime, timezone, timedelta
from uuid import uuid4
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from ipaddress import IPv6Address

from app.database.connection import SessionLocal

from app.database.models import (
    AuthenticationWindow,
    Incident,
    IncidentWindow,
)

from app.services.window_correlation_service import (
    correlate_windows,
)

@pytest.fixture
def db():

    with SessionLocal() as session:

        try:
            yield session

        finally:
            session.rollback()

def create_window(
    db,
    source,
    minutes,
    risk="high",
):

    start = datetime(
        2026, 2, 1, 10, 0,
        tzinfo=timezone.utc,
    )

    scores = {
        "low": 0.01,
        "medium": 0.15,
        "high": 0.90,
    }

    window = AuthenticationWindow(
        window_start=start + timedelta(minutes=minutes),
        source=source,
        total_attempts=20,
        failed_attempts=18,
        successful_attempts=2,
        failure_ratio=0.9,
        unique_users=5,
        unique_destinations=1,
        attempt_duration=120.0,
        avg_time_between_attempts=120 / 19,
        max_consecutive_failures=10,
        success_after_failure=1,
        ml_score=scores[risk],
        ml_class=int(risk == "high"),
        risk_level=risk,
        model_version="soc_v2",
    )

    db.add(window)
    db.flush()

    return window

def test_window_correlation(db):

    source = f"2001:db8::{uuid4().int % 65535:x}"

    windows = [
        create_window(db, source, 0),
        create_window(db, source, 15),
        create_window(db, source, 25, "medium"),
        create_window(db, source, 40),
        create_window(db, source, 80),
    ]

    results = correlate_windows(db, windows)

    print("\n--- CORRELATION RESULTS ---")

    for index, result in enumerate(results, 1):
        print(f"W{index}:", result)

    incidents = (
        db.query(Incident)
        .filter(Incident.source_ip == source)
        .all()
    )

    window_ids = [w.id for w in windows]

    mappings = (
        db.query(IncidentWindow)
        .filter(
            IncidentWindow.window_id.in_(window_ids)
        )
        .all()
    )

    print("\nTotal windows:", len(windows))
    print("Total incidents:", len(incidents))
    print("Total mappings:", len(mappings))

    assert len(incidents) == 2
    assert len(mappings) == 4

    # W1, W2 and W4 belong to the same incident
    assert (
        results[0]["incident_id"]
        == results[1]["incident_id"]
        == results[3]["incident_id"]
    )

    # W3 is medium risk
    assert results[2]["incident_id"] is None

    # W5 creates a separate incident
    assert results[4]["incident_id"] is not None

    assert (
        results[4]["incident_id"]
        != results[0]["incident_id"]
    )

    # Verify actual database mappings
    linked_ids = {
        mapping.window_id for mapping in mappings
    }

    assert linked_ids == {
        windows[0].id,
        windows[1].id,
        windows[3].id,
        windows[4].id,
    }

    print("All correlation checks passed")

def test_different_sources(db):

    windows = [
        create_window(db, "192.0.2.151", 0),
        create_window(db, "192.0.2.152", 5),
    ]

    results = correlate_windows(db, windows)

    assert len(results) == 2

    assert (
        results[0]["incident_id"]
        != results[1]["incident_id"]
    )

    assert all(r["incident_created"] for r in results)

@pytest.mark.parametrize(
    "gap,expected_incidents",
    [
        (15, 1),
        (30, 1),
        (35, 2),
        (60, 2),
    ],
)
def test_correlation_interval(db, gap, expected_incidents):

    source = f"2001:db8::{uuid4().int % 65535:x}"

    windows = [
        create_window(db, source, 0),
        create_window(db, source, gap),
    ]

    results = correlate_windows(db, windows)

    incident_ids = {
        result["incident_id"]
        for result in results
    }

    assert len(incident_ids) == expected_incidents

def test_duplicate_window_mapping(db):

    window = create_window(db, "192.0.2.153", 0)

    first = correlate_windows(db, [window])
    second = correlate_windows(db, [window])

    assert first[0]["incident_id"] == second[0]["incident_id"]

    assert second[0]["incident_created"] is False
    assert second[0]["window_linked"] is False

    count = (
        db.query(IncidentWindow)
        .filter(IncidentWindow.window_id == window.id)
        .count()
    )

    assert count == 1
def test_closed_incident(db):

    source = "192.0.2.154"

    first_window = create_window(db, source, 0)

    first = correlate_windows(db, [first_window])

    incident = db.get(
        Incident,
        first[0]["incident_id"]
    )

    incident.status = "CLOSED"

    db.flush()

    second_window = create_window(db, source, 10)

    second = correlate_windows(db, [second_window])

    assert second[0]["incident_created"] is True

    assert (
        first[0]["incident_id"]
        != second[0]["incident_id"]
    )
@pytest.mark.parametrize(
    "current_status,expected_status,expected_flag",
    [
        ("PENDING", "PENDING", False),
        ("RUNNING", "RUNNING", True),
        ("COMPLETED", "PENDING", False),
        ("FAILED", "PENDING", False),
    ],
)
def test_investigation_status(
    db,
    current_status,
    expected_status,
    expected_flag,
):

    source = f"2001:db8::{uuid4().int % 65535:x}"

    first_window = create_window(db, source, 0)

    first = correlate_windows(db, [first_window])

    incident = db.get(
        Incident,
        first[0]["incident_id"]
    )

    incident.investigation_status = current_status

    db.flush()

    second_window = create_window(db, source, 10)

    second = correlate_windows(db, [second_window])

    db.refresh(incident)

    assert second[0]["incident_id"] == incident.id

    assert incident.investigation_status == expected_status

    assert incident.reassessment_required == expected_flag

def test_risk_downgrade(db):

    window = create_window(db, "192.0.2.155", 0)

    first = correlate_windows(db, [window])

    incident = db.get(
        Incident,
        first[0]["incident_id"]
    )

    incident.investigation_status = "COMPLETED"

    window.risk_level = "medium"
    window.ml_score = 0.15
    window.ml_class = 0

    db.flush()

    second = correlate_windows(db, [window])

    db.refresh(incident)

    assert second[0]["incident_id"] == incident.id
    assert second[0]["incident_created"] is False
    assert second[0]["window_linked"] is False

    assert incident.status == "OPEN"
    assert incident.investigation_status == "PENDING"

    count = (
        db.query(IncidentWindow)
        .filter(IncidentWindow.window_id == window.id)
        .count()
    )

    assert count == 1

def test_late_arriving_window(db):

    source = "192.0.2.156"

    newer = create_window(db, source, 30)

    first = correlate_windows(db, [newer])

    older = create_window(db, source, 10)

    second = correlate_windows(db, [older])

    assert (
        first[0]["incident_id"]
        == second[0]["incident_id"]
    )

    assert second[0]["incident_created"] is False
    assert second[0]["window_linked"] is True

def test_concurrent_incident_creation():

    source = str(
        IPv6Address(
            (0x20010DB8 << 96)
            | (uuid4().int & ((1 << 96) - 1))
        )
    )

    barrier = Barrier(2)

    def execute_request(minutes):

        with SessionLocal() as session:

            with session.begin():

                window = create_window(
                    session,
                    source,
                    minutes,
                )

                barrier.wait(timeout=30)

                result = correlate_windows(
                    session,
                    [window],
                )

                return result[0]

    try:

        with ThreadPoolExecutor(max_workers=2) as executor:

            future_a = executor.submit(
                execute_request, 0
            )

            future_b = executor.submit(
                execute_request, 5
            )

            result_a = future_a.result()
            result_b = future_b.result()

        print("\nRequest A:", result_a)
        print("Request B:", result_b)

        # Both windows must share one incident
        assert (
            result_a["incident_id"]
            == result_b["incident_id"]
        )

        # Only one request should create an incident
        assert sum([
            result_a["incident_created"],
            result_b["incident_created"],
        ]) == 1

        with SessionLocal() as session:

            incidents = (
                session.query(Incident)
                .filter(Incident.source_ip == source)
                .all()
            )

            windows = (
                session.query(AuthenticationWindow)
                .filter(AuthenticationWindow.source == source)
                .all()
            )

            assert len(incidents) == 1
            assert len(windows) == 2

            mappings = (
                session.query(IncidentWindow)
                .filter(
                    IncidentWindow.incident_id
                    == incidents[0].id
                )
                .all()
            )

            assert len(mappings) == 2

            assert {m.window_id for m in mappings} == {
                w.id for w in windows
            }

            print("Total incidents:", len(incidents))
            print("Total windows:", len(windows))
            print("Total mappings:", len(mappings))

            print("PASS: No duplicate incidents")

    finally:

        # Remove committed test records
        with SessionLocal() as session:

            with session.begin():

                window_ids = [
                    row[0]
                    for row in session.query(
                        AuthenticationWindow.id
                    ).filter(
                        AuthenticationWindow.source == source
                    )
                ]

                session.query(IncidentWindow).filter(
                    IncidentWindow.window_id.in_(window_ids)
                ).delete(synchronize_session=False)

                session.query(AuthenticationWindow).filter(
                    AuthenticationWindow.source == source
                ).delete(synchronize_session=False)

                session.query(Incident).filter(
                    Incident.source_ip == source
                ).delete(synchronize_session=False)

        print("Test cleanup completed")

def test_v2_incident_statistics(db):

    source = f"2001:db8::{uuid4().int % 65535:x}"

    # Create 12 linked authentication windows
    windows = [
        create_window(db, source, i * 5)
        for i in range(12)
    ]

    # Modify the earliest window
    windows[0].total_attempts = 100
    windows[0].failed_attempts = 80
    windows[0].successful_attempts = 20
    windows[0].failure_ratio = 0.8
    windows[0].ml_score = 0.99

    db.flush()

    results = correlate_windows(db, windows)

    incident_ids = {
        result["incident_id"]
        for result in results
    }

    assert len(incident_ids) == 1

    incident_id = results[0]["incident_id"]

    def test_session():
        return Session(
            bind=db.connection(),
            join_transaction_mode="create_savepoint",
        )

    with patch(
        "app.tools.security_tools.SessionLocal",
        side_effect=test_session,
    ):

        context = get_incident_context.invoke({
            "incident_id": incident_id
        })

        statistics = get_incident_statistics.invoke({
            "incident_id": incident_id
        })

    print("\n--- INCIDENT STATISTICS ---")

    print(json.dumps(
        statistics,
        indent=4,
        default=str,
    ))

    # Verify context truncation
    assert context["status"] == "success"
    assert context["total_windows"] == 12
    assert context["returned_windows"] == 10
    assert context["is_truncated"] is True

    assert windows[0].id not in {
        w["window_id"] for w in context["windows"]
    }

    print("PASS: Context truncation")

    # Verify complete statistics
    assert statistics["status"] == "success"
    assert statistics["total_windows"] == 12

    auth = statistics["authentication_statistics"]

    assert auth["total_attempts"] == 320
    assert auth["failed_attempts"] == 278
    assert auth["successful_attempts"] == 42

    print("PASS: Complete window aggregation")

    # Verify failure ratio
    assert auth["failure_ratio"] == pytest.approx(
        278 / 320
    )

    print("PASS: Weighted failure ratio")

    # Verify maximum values
    assert auth["maximum_failed_logins"] == 80
    assert auth["max_users_per_window"] == 5

    assert (
        auth["success_after_failure_observed"]
        is True
    )

    print("PASS: Behavioural statistics")

    # Verify ML statistics
    ml = statistics["ml_statistics"]

    assert ml["highest_ml_score"] == pytest.approx(0.99)

    print("PASS: Highest ML score preserved")

    # Verify temporal statistics
    timing = statistics["time_statistics"]

    assert timing["window_start_span_seconds"] == 3300

    print("PASS: Temporal statistics")

    print("All incident statistics checks passed")

def test_v2_ip_history(db):

    source = str(
        IPv6Address(
            (0x20010DB8 << 96)
            | (uuid4().int & ((1 << 96) - 1))
        )
    )

    # Generate six authentication windows
    windows = [
        create_window(db, source, 0, "low"),
        create_window(db, source, 5, "low"),
        create_window(db, source, 10, "medium"),
        create_window(db, source, 15, "high"),
        create_window(db, source, 20, "medium"),
        create_window(db, source, 25, "high"),
    ]

    # Unrelated source IP
    unrelated = create_window(
        db, "192.0.2.191", 30, "high"
    )

    def test_session():
        return Session(
            bind=db.connection(),
            join_transaction_mode="create_savepoint",
        )

    with patch(
        "app.tools.security_tools.SessionLocal",
        side_effect=test_session,
    ):

        result = search_ip_history.invoke({
            "source_ip": source
        })

    print("\n--- IP HISTORY ---")

    print(json.dumps(result, indent=4, default=str))

    assert result["status"] == "success"
    assert result["source_ip"] == source

    history = result["authentication_history"]

    # Verify retrieval limit
    assert history["total_windows"] == 6
    assert history["returned_windows"] == 5
    assert history["is_truncated"] is True

    print("PASS: Window retrieval limit")

    recent = history["recent_windows"]

    # Verify chronological ordering
    assert [w["window_id"] for w in recent] == [
        w.id for w in reversed(windows[1:])
    ]

    print("PASS: Reverse chronological ordering")

    # Verify all risk levels
    assert {w["risk_level"] for w in recent} == {
        "low", "medium", "high"
    }

    print("PASS: All risk levels retrieved")

    # Verify source isolation
    assert unrelated.id not in {
        w["window_id"] for w in recent
    }

    print("PASS: Source IP isolation")

    # Verify legacy response compatibility
    assert "total_events" in result
    assert "recent_events" in result

    print("PASS: Legacy response fields preserved")

    print("All IP history checks passed")