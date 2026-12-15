from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.database.models import Incident, IncidentEvent, SecurityEvent
import uuid

def correlate_event(db: Session, event: SecurityEvent, ml_prediction: dict) -> dict:
    if ml_prediction["class_id"] == 0:
        return {"incident_created": False, "incident_id": None, "message": "Benign event ignored."}

    time_threshold = datetime.utcnow() - timedelta(minutes=30)

    # Only look at incident lifecycle status, not investigation status
    existing_incident = db.query(Incident).filter(
        Incident.source_ip == event.source_ip,
        Incident.destination_asset == event.destination_asset,
        Incident.status == "OPEN",
        Incident.last_updated >= time_threshold
    ).first()

    if existing_incident:
        incident_id = existing_incident.id
        existing_incident.last_updated = datetime.utcnow()
        message = "Event added to existing incident."
        created = False
    else:
        incident_id = str(uuid.uuid4())
        new_incident = Incident(
            id=incident_id,
            source_ip=event.source_ip,
            destination_asset=event.destination_asset,
            status="OPEN",
            investigation_status="PENDING"
        )
        db.add(new_incident)
        db.commit()
        message = "New incident created."
        created = True

    # Prevent duplicate link for same event
    already_linked = db.query(IncidentEvent).filter(
        IncidentEvent.incident_id == incident_id,
        IncidentEvent.event_id == event.id
    ).first()

    if not already_linked:
        link = IncidentEvent(
            id=str(uuid.uuid4()),
            incident_id=incident_id,
            event_id=event.id
        )
        db.add(link)
        db.commit()

    return {
        "incident_created": created,
        "incident_id": incident_id,
        "message": message
    }