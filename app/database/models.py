from sqlalchemy import Column, String, DateTime, Integer, ForeignKey
from sqlalchemy.orm import declarative_base
from datetime import datetime
import uuid

# THIS IS THE CRITICAL LINE
Base = declarative_base()

class SecurityEvent(Base):
    __tablename__ = "security_events"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=datetime.utcnow)
    source_ip = Column(String)
    destination_asset = Column(String)
    failed_logins = Column(Integer)
    bytes_transferred = Column(Integer)
    severity = Column(Integer)
    ml_class = Column(Integer)
    ml_confidence = Column(String)
    raw_payload = Column(String)

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    source_ip = Column(String)
    destination_asset = Column(String)

    # Human-facing lifecycle
    status = Column(String, default="OPEN")

    # AI investigation lifecycle (NEW)
    investigation_status = Column(String, default="PENDING")
    investigation_error = Column(String, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    last_updated = Column(DateTime, default=datetime.utcnow)

class IncidentEvent(Base):
    __tablename__ = "incident_events"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    incident_id = Column(String, ForeignKey("incidents.id"))
    event_id = Column(String, ForeignKey("security_events.id"))

class InvestigationReport(Base):
    __tablename__ = "investigation_reports"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    incident_id = Column(String, ForeignKey("incidents.id"))
    report_json = Column(String)
    generated_at = Column(DateTime, default=datetime.utcnow)
    generated_at = Column(DateTime, default=datetime.utcnow)