from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.database.models import Incident, IncidentEvent, SecurityEvent
import uuid

def correlate_event(db: Session, event: SecurityEvent, ml_prediction: dict) -> dict:
    """
    Takes a newly saved event and ML prediction. 
    Checks if it belongs to an existing incident or creates a new one.
    """
    # If the ML model says it's Benign (class 0), we don't create an incident.
    if ml_prediction["class_id"] == 0:
        return {"incident_created": False, "incident_id": None, "message": "Benign event ignored."}

    # 1. Look for an OPEN incident for this source_ip AND destination_asset in the last 30 mins
    time_threshold = datetime.utcnow() - timedelta(minutes=30)
    
    existing_incident = db.query(Incident).filter(
        Incident.source_ip == event.source_ip,
        Incident.destination_asset == event.destination_asset,
        Incident.status == "OPEN",
        Incident.last_updated >= time_threshold
    ).first()

    if existing_incident:
        # Add to existing incident
        incident_id = existing_incident.id
        existing_incident.last_updated = datetime.utcnow()
        db.commit()
        message = "Event added to existing incident."
    else:
        # Create a new incident
        incident_id = str(uuid.uuid4())
        new_incident = Incident(
            id=incident_id,
            source_ip=event.source_ip,
            destination_asset=event.destination_asset,
            status="OPEN"
        )
        db.add(new_incident)
        db.commit()
        message = "New incident created."

    # 2. Link the event to the incident
    link = IncidentEvent(
        id=str(uuid.uuid4()),
        incident_id=incident_id,
        event_id=event.id
    )
    db.add(link)
    db.commit()

    # Return the incident ID so FastAPI knows whether to trigger the Agent
    return {
        "incident_created": not bool(existing_incident),
        "incident_id": incident_id,
        "message": message
    }