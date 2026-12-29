from datetime import datetime, timedelta
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.database.models import  AuthenticationWindow, Incident, IncidentWindow
import hashlib
from sqlalchemy import text

CORRELATION_INTERVAL = timedelta(minutes=30)

def get_linked_incident_id(db: Session, window_id: str,) -> str | None:

    statement = (
        select(IncidentWindow.incident_id)
        .where(
            IncidentWindow.window_id == window_id
        )
    )

    return db.execute(statement).scalar_one_or_none()

def find_correlated_incident( db: Session, source: str, window_start: datetime,) -> Incident | None:

    # 1. Calculate correlation boundaries
    lower_bound = window_start - CORRELATION_INTERVAL
    upper_bound = window_start + CORRELATION_INTERVAL

    # 2. Find matching open incidents
    statement = (
        select(Incident, AuthenticationWindow.window_start)
        .join(
            IncidentWindow,
            Incident.id == IncidentWindow.incident_id,
        )
        .join(
            AuthenticationWindow,
            IncidentWindow.window_id == AuthenticationWindow.id,
        )
        .where(
            Incident.source_ip == source,
            Incident.status == "OPEN",
            AuthenticationWindow.source == source,
            AuthenticationWindow.window_start.between(
                lower_bound,
                upper_bound,
            ),
        )
    )

    matches = db.execute(statement).all()

    # 3. No matching incident
    if not matches:
        return None

    # 4. Select the closest matching window
    closest = min(
        matches,
        key=lambda row: (
            abs(row[1] - window_start),
            row[0].id,
        ),
    )

    return closest[0]

def create_incident( db: Session, source: str,) -> Incident:

    incident = Incident(
        source_ip=source,
        destination_asset=None,
        status="OPEN",
        investigation_status="PENDING",
    )

    db.add(incident)
    db.flush()

    return incident

def link_window_to_incident(db: Session,incident_id: str,window_id: str,) -> IncidentWindow:

    mapping = IncidentWindow(
        incident_id=incident_id,
        window_id=window_id,
    )

    db.add(mapping)
    db.flush()

    return mapping

def update_investigation_status( incident: Incident,) -> None:

    if incident.investigation_status == "RUNNING":

        incident.reassessment_required = True

    elif incident.investigation_status in (
        "PENDING",
        "COMPLETED",
        "FAILED",
    ):

        incident.investigation_status = "PENDING"
        incident.reassessment_required = False
        incident.investigation_error = None

    else:
        raise ValueError(
            "Unexpected investigation status."
        )

    incident.last_updated = datetime.utcnow()

def lock_correlation_sources(db: Session, sources: list[str],) -> None:

    lock_ids = set()

    for source in sources:

        key = f"incident_source:{source}"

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

def get_incident_for_update( db: Session,incident_id: str,) -> Incident:

    statement = (
        select(Incident)
        .where(Incident.id == incident_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    return db.execute(statement).scalar_one()

def correlate_window(db: Session,window: AuthenticationWindow,) -> dict:

    # 1. Check existing mapping
    linked_id = get_linked_incident_id(
        db, window.id
    )

    if linked_id:

        incident = get_incident_for_update(
            db, linked_id
        )

        if incident.status == "OPEN":
            update_investigation_status(incident)
            db.flush()

        return {
            "incident_id": incident.id,
            "incident_created": False,
            "window_linked": False,
        }

    # 2. Ignore unlinked low and medium risk windows
    if window.risk_level != "high":

        return {
            "incident_id": None,
            "incident_created": False,
            "window_linked": False,
        }

    # 3. Search for a related incident
    incident = find_correlated_incident(
        db,
        window.source,
        window.window_start,
    )

    created = False

    # 4. Lock an existing incident
    if incident is not None:

        incident = get_incident_for_update(
            db, incident.id
        )

        if incident.status != "OPEN":
            incident = None

    # 5. Create or reuse incident
    if incident is None:

        incident = create_incident(
            db, window.source
        )

        created = True

    else:
        update_investigation_status(incident)

    # 6. Link window to incident
    link_window_to_incident(
        db,
        incident.id,
        window.id,
    )

    return {
        "incident_id": incident.id,
        "incident_created": created,
        "window_linked": True,
    }

def correlate_windows(db: Session,windows: list[AuthenticationWindow],) -> list[dict]:

    if not windows:
        return []

    sources = list({
        window.source for window in windows
    })

    lock_correlation_sources(db, sources)

    ordered_windows = sorted(
        windows,
        key=lambda window: (
            window.source,
            window.window_start,
        ),
    )

    results = []

    for window in ordered_windows:

        result = correlate_window(db, window)

        results.append(result)

    return results