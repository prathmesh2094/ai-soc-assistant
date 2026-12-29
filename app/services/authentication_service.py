from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from app.database.models import AuthenticationEvent, AuthenticationWindow, IncidentWindow
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, and_, or_ ,func
import pandas as pd
from app.ml.predict_windows import WindowPredictor
import hashlib
from sqlalchemy import text
from app.services.window_correlation_service import  correlate_windows

class EventConflictError(ValueError):
    """Raised when an event ID has conflicting data."""
    pass


EVENT_FIELDS = (
    "timestamp",
    "source",
    "username",
    "destination_asset",
    "status",
)

WINDOW_UPDATE_FIELDS = (
    "total_attempts",
    "failed_attempts",
    "successful_attempts",
    "failure_ratio",
    "unique_users",
    "unique_destinations",
    "attempt_duration",
    "avg_time_between_attempts",
    "max_consecutive_failures",
    "success_after_failure",
    "ml_score",
    "ml_class",
    "risk_level",
    "model_version",
)

def event_matches( existing: AuthenticationEvent, incoming: dict,) -> bool:

    return all(
        getattr(existing, field) == incoming[field]
        for field in EVENT_FIELDS
    )

def validate_batch_conflicts( events: list[dict],) -> list[dict]:

    unique_events = {}

    for event in events:

        event_id = event.get("event_id")

        if event_id is None or not str(event_id).strip():
            raise ValueError(
                "Event IDs are required for persistent ingestion."
            )

        event_id = str(event_id).strip()

        if event_id in unique_events:

            existing = unique_events[event_id]

            if any(
                existing[field] != event[field]
                for field in EVENT_FIELDS
            ):
                raise EventConflictError(
                    f"Conflicting data for event ID: {event_id}"
                )

            continue

        unique_events[event_id] = {
            **event,
            "event_id": event_id,
        }

    return list(unique_events.values())

def insert_authentication_events(db: Session,  events: list[dict],) -> list[str]:

    # 1. Reject empty batches
    if not events:
        raise ValueError(
            "Authentication events cannot be empty."
        )

    # 2. Validate and remove identical duplicates
    events = validate_batch_conflicts(events)

    # 3. Insert new events
    statement = (
        insert(AuthenticationEvent)
        .on_conflict_do_nothing(
            index_elements=["event_id"]
        )
        .returning(AuthenticationEvent.event_id)
    )

    result = db.execute(statement, events)

    inserted_ids = list(result.scalars().all())

    # 4. Identify skipped events
    inserted_set = set(inserted_ids)

    skipped_events = {
        event["event_id"]: event
        for event in events
        if event["event_id"] not in inserted_set
    }

    # 5. Return early if all events are new
    if not skipped_events:
        return inserted_ids

    # 6. Retrieve existing events in a single query
    query = select(AuthenticationEvent).where(
        AuthenticationEvent.event_id.in_(
            list(skipped_events)
        )
    )

    existing_events = db.execute(
        query
    ).scalars().all()

    # 7. Verify all skipped records are available
    if len(existing_events) != len(skipped_events):
        raise RuntimeError(
            "Unable to verify existing authentication events."
        )

    # 8. Detect conflicting database records
    for existing in existing_events:

        incoming = skipped_events[existing.event_id]

        if not event_matches(existing, incoming):
            raise EventConflictError(
                f"Conflicting data for event ID: "
                f"{existing.event_id}"
            )

    return inserted_ids

def identify_affected_windows( events: list[dict], inserted_ids: list[str],) -> list[tuple[str, datetime]]:

    inserted_set = set(inserted_ids)

    affected_windows = set()

    for event in events:

        event_id = str(event["event_id"]).strip()

        # Ignore previously stored events
        if event_id not in inserted_set:
            continue

        timestamp = event["timestamp"]

        if timestamp.utcoffset() is None:
            raise ValueError("Timezone-aware timestamp required.")

        timestamp = timestamp.astimezone(timezone.utc)

        # Round down to the five-minute boundary
        window_start = timestamp.replace(
            minute=(timestamp.minute // 5) * 5,
            second=0,
            microsecond=0,
        )

        affected_windows.add(
            (str(event["source"]), window_start)
        )

    return sorted(affected_windows)

def fetch_window_events(db: Session, affected_windows: list[tuple[str, datetime]],) -> list[dict]:

    if not affected_windows:
        return []

    conditions = []

    for source, window_start in affected_windows:

        window_end = window_start + timedelta(minutes=5)

        conditions.append(
            and_(
                AuthenticationEvent.source == source,
                AuthenticationEvent.timestamp >= window_start,
                AuthenticationEvent.timestamp < window_end,
            )
        )

    query = (
        select(
            AuthenticationEvent.event_id,
            AuthenticationEvent.timestamp,
            AuthenticationEvent.source,
            AuthenticationEvent.username,
            AuthenticationEvent.destination_asset,
            AuthenticationEvent.status,
        )
        .where(or_(*conditions))
        .order_by(
            AuthenticationEvent.source,
            AuthenticationEvent.timestamp,
            AuthenticationEvent.event_id,
        )
    )

    result = db.execute(query)

    return [
        dict(row)
        for row in result.mappings()
    ]

def predict_affected_windows(db: Session, affected_windows: list[tuple[str, datetime]], predictor: WindowPredictor,) -> list[dict]:

    if not affected_windows:
        return []

    # Retrieve complete authentication events
    events = fetch_window_events(db, affected_windows)

    if not events:
        raise ValueError("No authentication events found.")

    # Convert events into a DataFrame
    data = pd.DataFrame(events)

    # Perform batch prediction
    predictions = predictor.predict(data)

    # Verify that every affected window was processed
    if len(predictions) != len(set(affected_windows)):
        raise ValueError("Window prediction count mismatch.")

    return predictions.to_dict(orient="records")

def upsert_authentication_windows(db: Session, predictions: list[dict], model_version: str = "soc_v2",) -> list[str]:

    if not predictions:
        return []

    rows = []

    for prediction in predictions:

        row = {
            "source": prediction["source"],
            "window_start": prediction["window_start"],
            "model_version": model_version,
        }

        for field in WINDOW_UPDATE_FIELDS:
            if field != "model_version":
                row[field] = prediction[field]

        rows.append(row)

    statement = insert(AuthenticationWindow)

    update_values = {
        field: statement.excluded[field]
        for field in WINDOW_UPDATE_FIELDS
    }

    update_values["updated_at"] = func.now()

    statement = (
        statement.on_conflict_do_update(
            constraint="uq_auth_window_source_start",
            set_=update_values,
        )
        .returning(AuthenticationWindow.id)
    )

    result = db.execute(statement, rows)

    return list(result.scalars().all())

def lock_affected_windows( db: Session, affected_windows: list[tuple[str, datetime]],) -> None:

    lock_ids = set()

    for source, window_start in affected_windows:

        key = (
            f"auth_window:{source}:"
            f"{window_start.isoformat()}"
        )

        lock_id = int.from_bytes(
            hashlib.sha256(
                key.encode("utf-8")
            ).digest()[:8],
            byteorder="big",
            signed=True,
        )

        lock_ids.add(lock_id)

    for lock_id in sorted(lock_ids):

        db.execute(
            text(
                "SELECT pg_advisory_xact_lock(:lock_id)"
            ),
            {"lock_id": lock_id},
        )

def get_correlation_windows( db: Session, window_ids: list[str],) -> list[AuthenticationWindow]:

    if not window_ids:
        return []

    statement = (
        select(AuthenticationWindow)
        .outerjoin(
            IncidentWindow,
            AuthenticationWindow.id
            == IncidentWindow.window_id,
        )
        .where(
            AuthenticationWindow.id.in_(window_ids),
            or_(
                AuthenticationWindow.risk_level == "high",
                IncidentWindow.window_id.is_not(None),
            ),
        )
        .execution_options(populate_existing=True)
    )

    return list(db.execute(statement).scalars().all())


def process_authentication_batch(db: Session,events: list[dict], predictor: WindowPredictor,) -> dict:

    with db.begin():

        # 1. Persist raw authentication events
        inserted_ids = insert_authentication_events(db, events)

        # 2. Identify affected windows
        affected_windows = identify_affected_windows( events, inserted_ids)

        # 3. Acquire transaction-level locks
        lock_affected_windows(db, affected_windows)

        # 4. Perform ML inference
        predictions = predict_affected_windows( db, affected_windows, predictor)

        # 5. Persist aggregated windows
        window_ids = upsert_authentication_windows( db, predictions)
        # Retrieve windows requiring correlation
        correlation_windows = get_correlation_windows(db, window_ids)

        # Execute incident correlation
        correlation_results = correlate_windows( db, correlation_windows)

        # Collect unique incident IDs
        incident_ids = sorted({
            item["incident_id"]
            for item in correlation_results
            if item["incident_id"] is not None
        })

        # Count newly created incidents
        incidents_created = sum(
            item["incident_created"]
            for item in correlation_results
        )

        # Count newly created mappings
        windows_linked = sum(
            item["window_linked"]
            for item in correlation_results
        )
        # 6. Count investigation candidates
        candidates = sum(
            1 for prediction in predictions
            if prediction["investigation_candidate"]
        )

        # 7. Prepare response
        result = {
            "received_events": len(events),
            "inserted_events": len(inserted_ids),
            "duplicate_events": len(events) - len(inserted_ids),
            "processed_windows": len(window_ids),
            "investigation_candidates": candidates,
            "window_ids": window_ids,
            "incidents_created": incidents_created,
            "windows_linked": windows_linked,
            "incident_ids": incident_ids,
        }

    return result