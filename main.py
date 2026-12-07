from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List
from datetime import datetime
import uuid

app = FastAPI(title="AI SOC Assistant API")

# 1. Define the Data Model (What a log looks like)
class SecurityLog(BaseModel):
    event_type: str
    source_ip: str
    destination: str
    severity: str
    raw_message: str

# 2. Define the Response Model (What the API returns)
class AlertResponse(BaseModel):
    alert_id: str
    status: str
    message: str

# 3. In-memory database (We will upgrade to PostgreSQL later)
db_alerts = []

@app.get("/")
def health_check():
    return {"status": "SOC Assistant is running"}

# 4. The Ingest Endpoint
@app.post("/ingest-log", response_model=AlertResponse)
def ingest_log(log: SecurityLog):
    # Generate a unique ID for this alert
    alert_id = str(uuid.uuid4())
    
    # Store the log with the new ID
    alert_record = {
        "id": alert_id,
        "timestamp": datetime.now().isoformat(),
        "log_data": log.model_dump(),
        "analysis": "Pending AI analysis" # Placeholder for now
    }
    db_alerts.append(alert_record)
    
    return AlertResponse(
        alert_id=alert_id,
        status="received",
        message="Log successfully ingested and queued for analysis."
    )

# 5. The Fetch Endpoint (To see all alerts)
@app.get("/alerts")
def get_alerts():
    return {"total": len(db_alerts), "alerts": db_alerts}