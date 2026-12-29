from sqlalchemy import Column, String,  DateTime, Integer, ForeignKey, CheckConstraint, Index, func,Float,UniqueConstraint
from sqlalchemy.orm import declarative_base
from datetime import datetime
import uuid
from sqlalchemy import Boolean, false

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
    reassessment_required = Column(Boolean,nullable=False, default=False,server_default=false(),)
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

class AuthenticationEvent(Base):
    __tablename__ = "authentication_events"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()), )
    event_id = Column( String, nullable=True, unique=True,)
    timestamp = Column( DateTime(timezone=True), nullable=False,)
    source = Column( String(45),nullable=False,)
    username = Column( String(256),nullable=False,)
    destination_asset = Column( String(256), nullable=False,)
    status = Column( String(10), nullable=False,)
    ingested_at = Column( DateTime(timezone=True), nullable=False,server_default=func.now(),)
    __table_args__ = (
        CheckConstraint(
            "status IN ('Success', 'Fail')",
            name="ck_authentication_events_status",
        ),

        Index(
            "ix_authentication_events_source_timestamp",
            "source",
            "timestamp",
        ),
    )

class AuthenticationWindow(Base):
    __tablename__ = "authentication_windows"
    id = Column( String, primary_key=True,default=lambda: str(uuid.uuid4()),)
    window_start = Column( DateTime(timezone=True), nullable=False,)
    source = Column( String(45), nullable=False,)

    # Authentication statistics
    total_attempts = Column(Integer, nullable=False)
    failed_attempts = Column(Integer, nullable=False)
    successful_attempts = Column(Integer, nullable=False)
    failure_ratio = Column(Float, nullable=False)
    unique_users = Column(Integer, nullable=False)
    unique_destinations = Column(Integer, nullable=False)

    # Temporal behavioural features
    attempt_duration = Column(Float, nullable=False)
    avg_time_between_attempts = Column( Float, nullable=False,)
    max_consecutive_failures = Column( Integer, nullable=False,)
    success_after_failure = Column( Integer,  nullable=False,)

    # ML predictions
    ml_score = Column(Float, nullable=False)
    ml_class = Column(Integer, nullable=False)
    risk_level = Column( String(10), nullable=False,)
    model_version = Column( String(50),nullable=False,)
    updated_at = Column( DateTime(timezone=True), nullable=False, server_default=func.now(),  onupdate=func.now(),)

    __table_args__ = (
        UniqueConstraint(
            "source",
            "window_start",
            name="uq_auth_window_source_start",
        ),

        CheckConstraint(
            "total_attempts > 0 AND "
            "failed_attempts >= 0 AND "
            "successful_attempts >= 0 AND "
            "total_attempts = failed_attempts + successful_attempts",
            name="ck_auth_window_attempt_counts",
        ),

        CheckConstraint(
            "failure_ratio BETWEEN 0 AND 1",
            name="ck_auth_window_failure_ratio",
        ),

        CheckConstraint(
            "ml_score BETWEEN 0 AND 1",
            name="ck_auth_window_ml_score",
        ),

        CheckConstraint(
            "ml_class IN (0, 1)",
            name="ck_auth_window_ml_class",
        ),

        CheckConstraint(
            "success_after_failure IN (0, 1)",
            name="ck_auth_window_success_after_failure",
        ),

        CheckConstraint(
            "risk_level IN ('low', 'medium', 'high')",
            name="ck_auth_window_risk_level",
        ),
    )

class IncidentWindow(Base):
    __tablename__ = "incident_windows"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()),)
    incident_id = Column( String, ForeignKey("incidents.id"),nullable=False, index=True,)
    window_id = Column(String,ForeignKey("authentication_windows.id"),nullable=False,unique=True,)
    linked_at = Column( DateTime(timezone=True), nullable=False,server_default=func.now(),)
