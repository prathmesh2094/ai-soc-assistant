from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
import uuid
import json
from app.database.connection import get_db
from app.database.models import SecurityEvent, Incident, IncidentEvent
from app.services.detection_service import predict_threat
from app.services.correlation_service import correlate_event

router = APIRouter()

# 1. The Pydantic Input Model
class SecurityLogInput(BaseModel):
    source_ip: str
    destination_asset: str
    severity: int
    failed_logins: int
    destination_port: int
    bytes_transferred: int
    is_internal_ip: int
    duration_seconds: int
    geo_location_risk: int
    time_of_day: int
    is_known_malware_hash: int
    source_ip_frequency: int
    user_privilege_level: int

@router.post("/events/ingest")
def ingest_event(log: SecurityLogInput, db: Session = Depends(get_db)):
    # 1. Prepare data for ML
    event_data = log.model_dump()
    
    # 2. Run ML Detection
    ml_prediction = predict_threat(event_data)
    if "error" in ml_prediction:
        raise HTTPException(status_code=500, detail="ML Model failed to load.")

    # 3. Save to Database
    event_id = str(uuid.uuid4())
    new_event = SecurityEvent(
        id=event_id,
        source_ip=log.source_ip,
        destination_asset=log.destination_asset,
        severity=log.severity,
        failed_logins=log.failed_logins,
        bytes_transferred=log.bytes_transferred,
        ml_class=ml_prediction["class_id"],
        ml_confidence=str(ml_prediction["confidence"]),
        raw_payload=json.dumps(event_data)
    )
    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    # 4. Run Correlation Logic
    correlation_result = correlate_event(db, new_event, ml_prediction)

    # 5. Trigger Agent (If a new incident was created)
    agent_triggered = False
    if correlation_result["incident_created"]:
        # This is where we will call the LangGraph Agent in the future
        print(f"🚨 TRIGGERING AGENT FOR INCIDENT: {correlation_result['incident_id']}")
        agent_triggered = True

    return {
        "event_id": event_id,
        "ml_prediction": ml_prediction["class_name"],
        "confidence": ml_prediction["confidence"],
        "incident_id": correlation_result["incident_id"],
        "agent_triggered": agent_triggered,
        "message": correlation_result["message"]
    }