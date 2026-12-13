from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from pydantic import BaseModel
import uuid
import json
from datetime import datetime

from app.database.connection import get_db
from app.database.models import SecurityEvent, Incident, IncidentEvent, InvestigationReport
from app.services.detection_service import predict_threat
from app.services.correlation_service import correlate_event
from app.agent.graph import soc_agent
from langchain_core.messages import HumanMessage

router = APIRouter()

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

# --- The Background Task Function ---
def investigate_incident_background(incident_id: str, source_ip: str, threat_type: str, db_session_factory):
    print(f"🕵️ Agent started investigation for Incident: {incident_id}")
    
    # 1. Construct the prompt for the agent
    prompt = f"""
    You are an expert SOC Analyst. Investigate the following incident:
    Incident ID: {incident_id}
    Source IP: {source_ip}
    Threat Type: {threat_type}
    
    Use your tools to check IP reputation and search IP history.
    Then, get the SOC playbook for this threat type.
    
    Generate a structured JSON incident report containing ONLY:
    - "summary": A brief 2-3 sentence summary of the incident.
    - "investigation": The findings from your tools.
    - "recommended_actions": A list of actions based on the playbook.
    """
    
    # 2. Run the Agent
    initial_state = {"messages": [HumanMessage(content=prompt)]}
    final_report = ""
    
    # We use .invoke() here instead of .stream() to get the final output cleanly
    result = soc_agent.invoke(initial_state)
    final_report = result["messages"][-1].content

    # 3. Save the report to PostgreSQL
    db = db_session_factory()
    try:
        new_report = InvestigationReport(
            id=str(uuid.uuid4()),
            incident_id=incident_id,
            report_json=final_report,
            generated_at=datetime.utcnow()
        )
        db.add(new_report)
        
        # Optionally update the incident status
        incident = db.query(Incident).filter(Incident.id == incident_id).first()
        if incident:
            incident.status = "INVESTIGATED"
            
        db.commit()
        print(f"✅ Agent finished investigation for Incident: {incident_id}. Report saved.")
    except Exception as e:
        print(f"❌ Error saving AI report: {e}")
    finally:
        db.close()

@router.post("/events/ingest")
def ingest_event(log: SecurityLogInput, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    event_data = log.model_dump()
    ml_prediction = predict_threat(event_data)
    if "error" in ml_prediction:
        raise HTTPException(status_code=500, detail="ML Model failed to load.")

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

    correlation_result = correlate_event(db, new_event, ml_prediction)

    # --- TRIGGER THE AGENT IN THE BACKGROUND ---
    if correlation_result["incident_created"]:
        incident_id = correlation_result["incident_id"]
        
        # We pass the database session factory so the background task can open its own connection
        from app.database.connection import SessionLocal
        background_tasks.add_task(
            investigate_incident_background,
            incident_id=incident_id,
            source_ip=log.source_ip,
            threat_type=ml_prediction["class_name"],
            db_session_factory=SessionLocal
        )
        print(f"🚀 Background task queued for Incident: {incident_id}")

    return {
        "event_id": event_id,
        "ml_prediction": ml_prediction["class_name"],
        "confidence": ml_prediction["confidence"],
        "incident_id": correlation_result["incident_id"],
        "message": correlation_result["message"]
    }

@router.get("/incidents")
def get_incidents(db: Session = Depends(get_db)):
    """Fetches all incidents and their associated AI reports."""
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    
    result = []
    for inc in incidents:
        # Find the latest report for this incident
        report = db.query(InvestigationReport).filter(
            InvestigationReport.incident_id == inc.id
        ).order_by(InvestigationReport.generated_at.desc()).first()
        
        result.append({
            "incident_id": inc.id,
            "source_ip": inc.source_ip,
            "destination_asset": inc.destination_asset,
            "status": inc.status,
            "created_at": inc.created_at.isoformat(),
            "ai_report": report.report_json if report else "Pending AI Investigation..."
        })
        
    return {"total": len(result), "incidents": result}