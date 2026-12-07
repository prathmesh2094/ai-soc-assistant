from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
from datetime import datetime
import uuid
import os
from dotenv import load_dotenv
from upstash_redis import Redis

# SQLAlchemy imports
from sqlalchemy import create_engine, Column, String, DateTime, JSON
from sqlalchemy.orm import declarative_base, sessionmaker

# 1. Load Environment Variables
load_dotenv()

# 2. Initialize Redis
redis = Redis.from_env()

# 3. Initialize PostgreSQL Database
DATABASE_URL = os.getenv("DATABASE_URL")
# Fix for SQLAlchemy needing 'postgresql://' instead of 'postgres://'
if DATABASE_URL and DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# 4. Define the Database Table Model
class DBAlert(Base):
    __tablename__ = "alerts"
    id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    event_type = Column(String)
    source_ip = Column(String)
    destination = Column(String)
    severity = Column(String)
    raw_message = Column(String)
    analysis = Column(String)

# Create the tables in Supabase (if they don't exist)
Base.metadata.create_all(bind=engine)

app = FastAPI(title="AI SOC Assistant API")

# --- Pydantic Models ---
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
    initial_analysis: str

# --- The Baseline Logic ---
def baseline_analysis(log: SecurityLog) -> str:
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
    analysis_result = baseline_analysis(log)
    
    # 1. SAVE TO POSTGRESQL (Permanent)
    db = SessionLocal()
    try:
        new_alert = DBAlert(
            id=alert_id,
            event_type=log.event_type,
            source_ip=log.source_ip,
            destination=log.destination,
            severity=log.severity,
            raw_message=log.raw_message,
            analysis=analysis_result
        )
        db.add(new_alert)
        db.commit()
        db.refresh(new_alert)
    finally:
        db.close()

    # 2. SAVE TO REDIS (Fast Cache for recent alerts)
    # We convert the DB data to a dictionary for Redis
    alert_dict = {
        "id": alert_id,
        "timestamp": datetime.now().isoformat(),
        "event_type": log.event_type,
        "source_ip": log.source_ip,
        "analysis": analysis_result
    }
    redis.lpush("recent_alerts", str(alert_dict))
    redis.ltrim("recent_alerts", 0, 4) # Keep only last 5
    
    return AlertResponse(
        alert_id=alert_id,
        status="received",
        message="Log ingested, saved to Postgres, and cached in Redis.",
        initial_analysis=analysis_result
    )

@app.get("/alerts")
def get_alerts():
    # Fetch ALL alerts from PostgreSQL
    db = SessionLocal()
    try:
        alerts = db.query(DBAlert).order_by(DBAlert.timestamp.desc()).all()
        # Convert SQLAlchemy objects to dictionaries
        result = []
        for a in alerts:
            result.append({
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "event_type": a.event_type,
                "source_ip": a.source_ip,
                "severity": a.severity,
                "analysis": a.analysis
            })
        return {"source": "PostgreSQL", "total": len(result), "alerts": result}
    finally:
        db.close()

@app.get("/alerts/recent")
def get_recent_alerts():
    recent = redis.lrange("recent_alerts", 0, -1)
    return {"source": "Redis Cache", "recent_alerts": recent}