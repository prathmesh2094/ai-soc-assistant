import pytest

from datetime import datetime, timezone, timedelta
from uuid import uuid4
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.database.connection import engine
from app.database.models import  AuthenticationEvent, AuthenticationWindow, Incident, IncidentWindow

@pytest.fixture
def client():

    with engine.connect() as connection:

        transaction = connection.begin()

        def test_session():
            return Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            )

        try:
            with patch(
                "app.api.auth_windows.SessionLocal",
                side_effect=test_session,
            ):
               with TestClient(app) as test_client:
                test_client.db_connection = connection
                yield test_client

        finally:
            transaction.rollback()

def create_event(
    event_id=None,
    source="192.0.2.240",
    username="john",
    status="Fail",
    seconds=0,
):

    timestamp = datetime(
        2026, 2, 1, 10, 0,
        tzinfo=timezone.utc
    ) + timedelta(seconds=seconds)

    return {
        "event_id": event_id or str(uuid4()),
        "timestamp": timestamp.isoformat(),
        "source": source,
        "username": username,
        "destination_asset": "ssh-server",
        "status": status,
    }

def test_successful_ingestion(client):

    events = [
        create_event(seconds=10),
        create_event(seconds=20),
        create_event(seconds=30),
    ]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert response.status_code == 200, response.text

    data = response.json()

    print("\nIngestion response:", data)

    assert data["received_events"] == 3
    assert data["inserted_events"] == 3
    assert data["duplicate_events"] == 0
    assert data["processed_windows"] == 1
    assert len(data["window_ids"]) == 1

def test_duplicate_ingestion(client):

    events = [
        create_event(seconds=10),
        create_event(seconds=20),
    ]

    first = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    second = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert first.status_code == 200
    assert second.status_code == 200

    data = second.json()

    assert data["inserted_events"] == 0
    assert data["duplicate_events"] == 2
    assert data["processed_windows"] == 0
    assert data["window_ids"] == []

def test_conflicting_event(client):

    event = create_event(status="Fail")

    first = client.post(
        "/v2/auth/windows/ingest",
        json={"events": [event]},
    )

    assert first.status_code == 200

    conflict = {
        **event,
        "status": "Success",
    }

    second = client.post(
        "/v2/auth/windows/ingest",
        json={"events": [conflict]},
    )

    assert second.status_code == 409

def test_missing_event_id(client):

    event = create_event()

    del event["event_id"]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": [event]},
    )

    assert response.status_code == 422

def test_invalid_status(client):

    event = create_event(status="Unknown")

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": [event]},
    )

    assert response.status_code == 422

def test_high_risk_ingestion(client):

    events = [
        create_event(
            source="192.0.2.241",
            username=f"user{i % 10}",
            status="Fail",
            seconds=i * 2,
        )
        for i in range(25)
    ]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["inserted_events"] == 25
    assert data["processed_windows"] == 1
    assert data["investigation_candidates"] == 1

def test_multiple_windows(client):

    events = [
        create_event(seconds=10),
        create_event(seconds=20),
        create_event(seconds=310),
        create_event(seconds=320),
    ]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["inserted_events"] == 4
    assert data["processed_windows"] == 2
    assert len(set(data["window_ids"])) == 2

def test_empty_batch(client):

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": []},
    )

    assert response.status_code == 422

def test_database_consistency(client):

    events = [
        create_event(seconds=10),
        create_event(seconds=20),
        create_event(seconds=30, status="Success"),
    ]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert response.status_code == 200

    data = response.json()

    event_ids = [
        event["event_id"] for event in events
    ]

    with Session(
        bind=client.db_connection,
        join_transaction_mode="create_savepoint",
    ) as db:

        raw_events = (
            db.query(AuthenticationEvent)
            .filter(
                AuthenticationEvent.event_id.in_(event_ids)
            )
            .all()
        )

        window = (
            db.query(AuthenticationWindow)
            .filter(
                AuthenticationWindow.id ==
                data["window_ids"][0]
            )
            .one()
        )

        assert len(raw_events) == 3
        assert window.total_attempts == 3
        assert window.failed_attempts == 2
        assert window.successful_attempts == 1
        assert window.failure_ratio == pytest.approx(2 / 3)
        assert window.max_consecutive_failures == 2
        assert window.success_after_failure == 1
        assert 0 <= window.ml_score <= 1

        print("Database consistency verified")

def test_ingestion_creates_incident(client):

    events = [
        create_event(
            source="192.0.2.171",
            username=f"user{i % 10}",
            status="Fail",
            seconds=i * 2,
        )
        for i in range(25)
    ]

    response = client.post(
        "/v2/auth/windows/ingest",
        json={"events": events},
    )

    assert response.status_code == 200, response.text

    data = response.json()

    print("\n--- INGESTION RESPONSE ---")
    print(data)

    assert data["inserted_events"] == 25
    assert data["processed_windows"] == 1
    assert data["investigation_candidates"] == 1
    assert data["incidents_created"] == 1
    assert data["windows_linked"] == 1
    assert len(data["incident_ids"]) == 1

    with Session(
        bind=client.db_connection,
        join_transaction_mode="create_savepoint",
    ) as db:

        incident = db.get(
            Incident,
            data["incident_ids"][0]
        )

        assert incident is not None
        assert incident.status == "OPEN"
        assert incident.investigation_status == "PENDING"
        assert incident.reassessment_required is False

        mapping = (
            db.query(IncidentWindow)
            .filter(
                IncidentWindow.incident_id == incident.id
            )
            .one()
        )

        assert mapping.window_id == data["window_ids"][0]

        print("Incident ID:", incident.id)
        print("Incident status:", incident.status)
        print("Investigation:", incident.investigation_status)
        print("Incident creation verified")

def test_ingestion_reuses_incident(client):

    def generate_batch(offset):

        return [
            create_event(
                source="192.0.2.172",
                username=f"user{i % 10}",
                status="Fail",
                seconds=offset + i * 2,
            )
            for i in range(25)
        ]

    first = client.post(
        "/v2/auth/windows/ingest",
        json={"events": generate_batch(0)},
    )

    second = client.post(
        "/v2/auth/windows/ingest",
        json={"events": generate_batch(600)},
    )

    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text

    first_data = first.json()
    second_data = second.json()

    print("\nFirst request:", first_data)
    print("Second request:", second_data)

    assert first_data["incidents_created"] == 1
    assert second_data["incidents_created"] == 0

    assert first_data["windows_linked"] == 1
    assert second_data["windows_linked"] == 1

    assert (
        first_data["incident_ids"]
        == second_data["incident_ids"]
    )

    assert (
        first_data["window_ids"]
        != second_data["window_ids"]
    )

    print("Cross-request correlation verified")