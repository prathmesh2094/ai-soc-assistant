from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
from datetime import datetime
import uuid
import os
from dotenv import load_dotenv
from upstash_redis import Redis

# 1. Load the .env file (This reads your REDIS_URL)
load_dotenv()

# 2. Initialize Upstash Redis
redis = Redis.from_env()

app = FastAPI(title="AI SOC Assistant API")

# --- Models ---
class SecurityLog(BaseModel):
    event_type: str
    source_ip: str
    destination: str
    severity: str
    raw_message: str

class AlertResponse(BaseModel):
    alert_id: str
    status: str
    message: str
    initial_analysis: str # NEW: We return the baseline analysis

# --- In-memory DB (We will upgrade to Postgres tomorrow) ---
db_alerts = []

# --- The "Dumb" Baseline Logic ---
def baseline_analysis(log: SecurityLog) -> str:
    """
    A simple rule-based function. No AI yet. 
    This proves our pipeline works before we add the LLM.
    """
    if log.severity.upper() == "HIGH":
        return "CRITICAL: High severity event detected. Immediate investigation required."
    elif log.event_type.lower() in ["brute force", "sql injection"]:
        return "WARNING: Known attack pattern detected."
    else:
        return "INFO: Routine event logged."

@app.get("/")
def health_check():
    return {"status": "SOC Assistant is running"}

@app.post("/ingest-log", response_model=AlertResponse)
def ingest_log(log: SecurityLog):
    alert_id = str(uuid.uuid4())
    
    # 1. Run the baseline analysis
    analysis_result = baseline_analysis(log)
    
    # 2. Create the record
    alert_record = {
        "id": alert_id,
        "timestamp": datetime.now().isoformat(),
        "log_data": log.model_dump(),
        "analysis": analysis_result
    }
    
    # 3. Save to our temporary list (permanent DB comes tomorrow)
    db_alerts.append(alert_record)
    
    # 4. SAVE TO REDIS CACHE (Last 5 alerts)
    # We push the new alert to a Redis list called "recent_alerts"
    redis.lpush("recent_alerts", str(alert_record))
    # We trim the list so it ONLY keeps the 5 most recent (0 to 4)
    redis.ltrim("recent_alerts", 0, 4)
    
    return AlertResponse(
        alert_id=alert_id,
        status="received",
        message="Log ingested and cached.",
        initial_analysis=analysis_result
    )

@app.get("/alerts")
def get_alerts():
    # This gets ALL alerts from memory
    return {"total": len(db_alerts), "alerts": db_alerts}

# NEW ENDPOINT: Fetch ONLY the recent alerts from Redis
@app.get("/alerts/recent")
def get_recent_alerts():
    # Fetch the 5 most recent items from Redis
    recent = redis.lrange("recent_alerts", 0, -1)
    return {"source": "Redis Cache", "recent_alerts": recent}