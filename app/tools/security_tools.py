import os
import requests
from langchain_core.tools import tool
from sqlalchemy.orm import Session
from app.database.connection import SessionLocal
from app.database.models import SecurityEvent, Incident,IncidentEvent
from app.rag.retrieval import search_soc_knowledgebase
import json
from uuid import UUID
from ipaddress import ip_address
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy import func
from app.rag.retrieval import adaptive_search

from sqlalchemy.orm import Session
from app.database.models import  AuthenticationWindow, IncidentWindow
import logging

logger = logging.getLogger(__name__)

def get_authentication_ip_history(db: Session, source_ip: str,) -> dict:

    query = db.query(AuthenticationWindow).filter(
        AuthenticationWindow.source == source_ip
    )

    total_windows = query.count()

    recent_windows = (
        query.order_by(
            AuthenticationWindow.window_start.desc(),
            AuthenticationWindow.id.desc(),
        )
        .limit(5)
        .all()
    )

    return {
        "total_windows": total_windows,
        "returned_windows": len(recent_windows),
        "is_truncated": total_windows > len(recent_windows),

        "recent_windows": [
            {
                "window_id": w.id,
                "window_start": w.window_start.isoformat(),
                "total_attempts": w.total_attempts,
                "failed_attempts": w.failed_attempts,
                "successful_attempts": w.successful_attempts,
                "failure_ratio": w.failure_ratio,
                "unique_users": w.unique_users,
                "unique_destinations": w.unique_destinations,
                "max_consecutive_failures":w.max_consecutive_failures,
                "success_after_failure": w.success_after_failure,
                "ml_score": round(w.ml_score, 4),
                "risk_level": w.risk_level,
            }

            for w in recent_windows
        ],
    }
@tool
def search_ip_history(source_ip: str) -> dict:
    """
    Retrieves security activity associated with a source IP.
    Returns legacy security event counts and recent events, together with authentication window counts and up to five recent authentication windows.
    Use this tool to investigate recurring authentication patterns and broader source IP activity.
    Results may include the current incident, unrelated activity, or activity occurring after the incident.
    Historical activity alone does not establish malicious intent.
    """

    # 1. Validate input
    try:
        ip_address(source_ip)
    except ValueError:
        return {
            "status": "error",
            "message": "Invalid IP address"
        }

    # 2. Open database session
    db = SessionLocal()

    try:
        # 3. Create base query
        query = db.query(SecurityEvent).filter(
            SecurityEvent.source_ip == source_ip
        )

        # 4. Count matching events
        total_events = query.count()

        # 5. Retrieve recent events
        recent_events = query.order_by(
            SecurityEvent.timestamp.desc().nulls_last(),
            SecurityEvent.id.desc()
        ).limit(5).all()

        authentication_history = (
            get_authentication_ip_history(
                db,
                source_ip,
            )
        )
        # 6. Construct structured output
        return {
            "status": "success",
            "source_ip": source_ip,
            "total_events": total_events,
            "authentication_history":authentication_history,
            "recent_events": [
                {
                    "event_id": e.id,
                    "timestamp": (
                        e.timestamp.isoformat()
                        if e.timestamp else None
                    ),
                    "destination_asset": e.destination_asset,
                    "failed_logins": e.failed_logins,
                    "bytes_transferred": e.bytes_transferred,
                    "severity": e.severity,
                    "ml_class": e.ml_class,
                    "ml_confidence": e.ml_confidence
                }
                for e in recent_events
            ]
        }

    # 7. Handle database errors
    except SQLAlchemyError:
        logger.exception("Failed to retrieve IP history")

        return {
            "status": "error",
            "message": "Unable to retrieve IP history"
        }

    # 8. Close database session
    finally:
        db.close()



@tool
def check_ip_reputation(source_ip: str) -> dict:
    """
    Retrieves external IP reputation evidence from AbuseIPDB.

    Use this tool to investigate public IP addresses.
    A zero abuse score does not establish that an IP is safe.
    Private and non-public IP addresses are not queried.
    """

    # 1. Validate IP address
    try:
        ip = ip_address(source_ip)

    except ValueError:
        return {
            "status": "error",
            "message": "Invalid IP address"
        }

    # 2. Check whether external lookup is applicable
    if not ip.is_global or ip.is_multicast:
        return {
            "status": "not_applicable",
            "source_ip": source_ip,
            "message": "Public reputation lookup is not applicable"
        }

    # 3. Retrieve API key
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        return {
            "status": "error",
            "message": "Threat intelligence API is not configured"
        }

    # 4. Prepare API request
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": str(ip),
        "maxAgeInDays": 90
    }

    try:
        # 5. Send HTTP request
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=10
        )

        response.raise_for_status()

        # 6. Extract response data
        data = response.json()["data"]

        # 7. Return structured evidence
        return {
            "status": "success",
            "source_ip": str(ip),
            "provider": "AbuseIPDB",
            "report_window_days": 90,
            "abuse_confidence_score": data["abuseConfidenceScore"],
            "total_reports": data["totalReports"],
            "last_reported_at": data.get("lastReportedAt"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "country_code": data.get("countryCode")
        }

    # 8. Handle timeout
    except requests.exceptions.Timeout:
        return {
            "status": "unavailable",
            "message": "Reputation lookup timed out"
        }

    # 9. Handle HTTP errors
    except requests.exceptions.HTTPError:
        return {
            "status": "unavailable",
            "http_status": response.status_code,
            "message": "Reputation provider returned an error"
        }

    # 10. Handle network errors
    except requests.exceptions.RequestException:
        return {
            "status": "unavailable",
            "message": "Unable to contact reputation provider"
        }

    # 11. Handle unexpected response structure
    except (ValueError, KeyError, TypeError):
        return {
            "status": "unavailable",
            "message": "Invalid response from reputation provider"
        }

@tool
def search_soc_playbooks(query: str) -> dict:
    """
    Retrieve relevant SOC investigation guidance,
    authentication playbooks and authoritative
    cybersecurity references.

    Retrieved knowledge provides background guidance
    and cannot independently establish an incident.
    """

    # Reject empty search queries
    if not isinstance(query, str) or not query.strip():
        return {
            "status": "error",
            "message": "Invalid knowledge search query.",
        }

    query = query.strip()

    # Select BM25 or hybrid retrieval automatically
    results = adaptive_search(
        query=query,
        n_results=5,
    )

    # Handle an empty knowledge base response
    if not results:
        return {
            "status": "no_results",
            "data": {
                "query": query,
                "results": [],
            },
            "message": "No SOC knowledge retrieved.",
        }

    retrieved_chunks = []

    for result in results:

        # Preserve information required for
        # source attribution and evidence validation
        retrieved_chunks.append({
            "chunk_id": result["chunk_id"],
            "document_id": result["document_id"],
            "title": result["title"],
            "organization": result["organization"],
            "document_type": result["document_type"],
            "source": result["source"],
            "page_number": result.get("page_number"),
            "section_path": result.get("section_path", []),
            "mitre_techniques": result.get(
                "mitre_techniques", []
            ),
            "content": result["text"],
        })

    # Return structured knowledge to the agent
    return {
        "status": "success",
        "data": {
            "query": query,
            "total_results": len(retrieved_chunks),
            "results": retrieved_chunks,
        },
    }

def get_authentication_window_context( db: Session, incident_id: str,) -> dict | None:

    query = (
        db.query(AuthenticationWindow)
        .join(
            IncidentWindow,
            AuthenticationWindow.id == IncidentWindow.window_id,
        )
        .filter(
            IncidentWindow.incident_id == incident_id
        )
    )

    total_windows = query.count()

    if total_windows == 0:
        return None

    windows = (
        query.order_by(
            AuthenticationWindow.window_start.desc(),
            AuthenticationWindow.id.desc(),
        )
        .limit(10)
        .all()
    )

    return {
        "evidence_source": "authentication_windows",
        "total_windows": total_windows,
        "returned_windows": len(windows),
        "is_truncated": total_windows > len(windows),

        "windows": [
            {
                "window_id": w.id,
                "window_start": w.window_start.isoformat(),
                "source": w.source,
                "total_attempts": w.total_attempts,
                "failed_attempts": w.failed_attempts,
                "successful_attempts": w.successful_attempts,
                "failure_ratio": w.failure_ratio,
                "unique_users": w.unique_users,
                "unique_destinations": w.unique_destinations,
                "max_consecutive_failures":w.max_consecutive_failures,
                "success_after_failure": w.success_after_failure,
                "attempt_duration": w.attempt_duration,
                "avg_time_between_attempts": w.avg_time_between_attempts,
                "ml_score": round(w.ml_score, 4),
                "ml_class": w.ml_class,
                "risk_level": w.risk_level,
                "model_version": w.model_version,
            }
            for w in windows
        ],
    }

@tool
def get_incident_context(incident_id: str) -> dict:
    """
    Retrieves incident details and associated security evidence.
    For authentication incidents, returns up to ten recent aggregated authentication windows containing behavioural features, ML predictions and risk classifications.
    For legacy incidents, returns up to ten recent security events.
    Returned records may represent a limited sample.
    Use incident statistics for complete incident-level counts.
    """

    # 1. Validate incident ID
    try:
        incident_id = str(UUID(incident_id))
    except (ValueError, TypeError):
        return {
            "status": "error",
            "message": "Invalid incident ID"
        }

    db = SessionLocal()

    try:
        # 2. Retrieve incident details
        incident = db.query(Incident).filter(
            Incident.id == incident_id
        ).first()

        if incident is None:
            return {
                "status": "not_found",
                "incident_id": incident_id,
                "message": "Incident does not exist"
            }

                # Retrieve V2 authentication evidence
        window_context = get_authentication_window_context(
            db,
            incident_id,
        )

        if window_context is not None:

            return {
                "status": "success",
                "incident_id": incident.id,
                "source_ip": incident.source_ip,
                "destination_asset": incident.destination_asset,
                "incident_status": incident.status,
                "investigation_status":incident.investigation_status,
                "created_at": (
                    incident.created_at.isoformat()
                    if incident.created_at else None
                ),

                "last_updated": (
                    incident.last_updated.isoformat()
                    if incident.last_updated else None
                ),

                **window_context,
            }

        # 3. Retrieve associated security events
        query = db.query(SecurityEvent).join(
            IncidentEvent,
            SecurityEvent.id == IncidentEvent.event_id
        ).filter(
            IncidentEvent.incident_id == incident_id
        ).distinct()

        # 4. Count all associated events
        total_events = query.count()

        # 5. Retrieve latest ten events
        recent_events = query.order_by(
            SecurityEvent.timestamp.desc().nulls_last(),
            SecurityEvent.id.desc()
        ).limit(10).all()

        # 6. Return structured context
        return {
            "status": "success",
            "evidence_source": "security_events",
            "incident_id": incident.id,
            "source_ip": incident.source_ip,
            "destination_asset": incident.destination_asset,
            "incident_status": incident.status,
            "investigation_status": incident.investigation_status,

            "created_at": (
                incident.created_at.isoformat()
                if incident.created_at else None
            ),

            "last_updated": (
                incident.last_updated.isoformat()
                if incident.last_updated else None
            ),

            "total_events": total_events,
            "returned_events": len(recent_events),
            "is_truncated": total_events > len(recent_events),

            "events": [
                {
                    "event_id": e.id,
                    "timestamp": (
                        e.timestamp.isoformat()
                        if e.timestamp else None
                    ),
                    "source_ip": e.source_ip,
                    "destination_asset": e.destination_asset,
                    "failed_logins": e.failed_logins,
                    "bytes_transferred": e.bytes_transferred,
                    "severity": e.severity,
                    "ml_class": e.ml_class,
                    "ml_confidence": e.ml_confidence
                }
                for e in recent_events
            ]
        }

    except SQLAlchemyError:
        logger.exception("Failed to retrieve incident context")

        return {
            "status": "error",
            "message": "Unable to retrieve incident context"
        }

    finally:
        db.close()

def get_authentication_window_statistics(db: Session,  incident_id: str,) -> dict | None:

    w = AuthenticationWindow

    # Calculate statistics across all linked windows
    stats = (
        db.query(
            func.count(w.id).label("total_windows"),
            func.sum(w.total_attempts).label("total_attempts"),
            func.sum(w.failed_attempts).label( "failed_attempts"),
            func.sum(w.successful_attempts).label( "successful_attempts"),
            func.max(w.failed_attempts).label("maximum_failed_logins"),
            func.max(w.unique_users).label("max_users_per_window"),
            func.max(w.unique_destinations).label("max_destinations_per_window"),
            func.max(w.max_consecutive_failures).label("max_consecutive_failures"),
            func.max(w.success_after_failure).label( "success_after_failure"),
            func.max(w.ml_score).label( "highest_ml_score"),
            func.min(w.window_start).label( "first_window"),
            func.max(w.window_start).label("last_window"),
            func.array_agg(w.window_start).label("window_starts"),
        )
        .join(
            IncidentWindow,
            w.id == IncidentWindow.window_id,
        )
        .filter(
            IncidentWindow.incident_id == incident_id
        )
        .one()
    )

    if stats.total_windows == 0:
        return None

    # Calculate overall failure ratio
    failure_ratio = (
        stats.failed_attempts / stats.total_attempts
    )
    # Calculate temporal relationships between linked windows
    window_minutes = 5
    window_seconds = window_minutes * 60

    window_starts = sorted(stats.window_starts)

    gaps = []

    for previous, current in zip( window_starts, window_starts[1:], ):
        difference = (
            current - previous
        ).total_seconds()

        gap = difference - window_seconds

        if gap > 0:
            gaps.append(gap)
    return {
        "status": "success",
        "incident_id": incident_id,
        "evidence_source": "authentication_windows",
        "total_windows": stats.total_windows,

        "authentication_statistics": {
            "total_attempts": stats.total_attempts,
            "failed_attempts": stats.failed_attempts,
            "successful_attempts": stats.successful_attempts,
            "failure_ratio": round(failure_ratio, 6),
            "maximum_failed_logins": stats.maximum_failed_logins,
            "max_users_per_window": stats.max_users_per_window,
            "max_destinations_per_window": stats.max_destinations_per_window,
            "max_consecutive_failures_per_window": stats.max_consecutive_failures,
            "success_after_failure_observed":bool(stats.success_after_failure),
        },

        "ml_statistics": {
            "highest_ml_score": round( float(stats.highest_ml_score), 4),
        },

        "time_statistics": {
            "first_window_start": stats.first_window.isoformat(),
            "last_window_start": stats.last_window.isoformat(),

            "window_start_span_seconds": (
                stats.last_window - stats.first_window
            ).total_seconds(),

            "window_duration_minutes": window_minutes,

            "all_windows_consecutive": (
                len(gaps) == 0
                if stats.total_windows > 1
                else None
            ),

            "gaps_between_windows": len(gaps),

            "maximum_gap_seconds": max(gaps, default=0),
        },

        "limitations": [
            "Gaps between linked windows do not prove inactivity.",
            "Statistics cover linked authentication windows only.",
            "Incident-wide distinct usernames and destinations "
            "cannot be determined from window counts alone.",
            "ML scores represent model estimates.",
        ],
    }


@tool
def get_incident_statistics(incident_id: str) -> dict:
    """
    Calculates incident-wide statistics across all associated authentication windows or legacy events.
    Use this tool for complete numerical analysis.
    Authentication window statistics contain aggregated behavioural features and ML predictions.
    ML predictions are estimates and do not independently establish malicious activity.
    """

    # 1. Validate incident ID
    try:
        incident_id = str(UUID(incident_id))

    except (ValueError, TypeError):
        return {
            "status": "error",
            "message": "Invalid incident ID"
        }

    db = SessionLocal()

    try:
        # 2. Verify incident exists
        incident = db.query(Incident).filter(
            Incident.id == incident_id
        ).first()

        if incident is None:
            return {
                "status": "not_found",
                "incident_id": incident_id
            }
        # Retrieve V2 authentication statistics
        window_statistics = (
            get_authentication_window_statistics(
                db,
                incident_id,
            )
        )

        if window_statistics is not None:
            return window_statistics
        # 3. Identify unique associated event IDs
        event_ids = db.query(
            IncidentEvent.event_id
        ).filter(
            IncidentEvent.incident_id == incident_id
        ).distinct()

        # 4. Calculate aggregate statistics
        stats = db.query(
            func.count(SecurityEvent.id).label("total_events"),

            func.sum(SecurityEvent.failed_logins).label("total_failed_logins"),

            func.avg(SecurityEvent.failed_logins).label("avg_failed_logins"),

            func.max(SecurityEvent.failed_logins).label("max_failed_logins"),

            func.count(SecurityEvent.failed_logins).label("known_failed_login_records"),

            func.sum(SecurityEvent.bytes_transferred).label("total_bytes"),

            func.avg(SecurityEvent.bytes_transferred).label("avg_bytes"),

            func.count(SecurityEvent.bytes_transferred).label("known_byte_records"),

            func.count(
                func.distinct(SecurityEvent.destination_asset)
            ).label("unique_assets"),

            func.min(SecurityEvent.timestamp).label("first_event"),

            func.max(SecurityEvent.timestamp).label("last_event")

        ).filter(
            SecurityEvent.id.in_(event_ids)
        ).one()

        # 5. Calculate ML class distribution
        class_distribution = db.query(
            SecurityEvent.ml_class,
            func.count(SecurityEvent.id)
        ).filter(
            SecurityEvent.id.in_(event_ids)
        ).group_by(
            SecurityEvent.ml_class
        ).all()

        # 6. Calculate severity distribution
        severity_distribution = db.query(
            SecurityEvent.severity,
            func.count(SecurityEvent.id)
        ).filter(
            SecurityEvent.id.in_(event_ids)
        ).group_by(
            SecurityEvent.severity
        ).all()

        # 7. Calculate observed incident duration
        duration_seconds = None

        if stats.first_event and stats.last_event:
            duration_seconds = (
                stats.last_event - stats.first_event
            ).total_seconds()

        # 8. Return structured statistics
        return {
            "status": "success",
            "incident_id": incident_id,
            "total_events": stats.total_events,

            "authentication_statistics": {
                "sum_failed_login_counts": stats.total_failed_logins,

                "average_failed_logins": (
                    round(float(stats.avg_failed_logins), 2)
                    if stats.avg_failed_logins is not None
                    else None
                ),

                "maximum_failed_logins": stats.max_failed_logins,

                "records_with_known_values":
                    stats.known_failed_login_records
            },

            "network_statistics": {
                "sum_recorded_bytes": stats.total_bytes,

                "average_bytes_transferred": (
                    round(float(stats.avg_bytes), 2)
                    if stats.avg_bytes is not None
                    else None
                ),

                "records_with_known_values":
                    stats.known_byte_records,

                "unique_destination_assets":
                    stats.unique_assets
            },

            "ml_class_distribution": {
                str(label) if label is not None else "unknown": count
                for label, count in class_distribution
            },

            "severity_distribution": {
                str(label) if label is not None else "unknown": count
                for label, count in severity_distribution
            },

            "timeline": {
                "first_event": (
                    stats.first_event.isoformat()
                    if stats.first_event else None
                ),

                "last_event": (
                    stats.last_event.isoformat()
                    if stats.last_event else None
                ),

                "observed_duration_seconds": duration_seconds
            }
        }

    except SQLAlchemyError:
        logger.exception(
            "Failed to calculate incident statistics"
        )

        return {
            "status": "error",
            "message": "Unable to calculate incident statistics"
        }

    finally:
        db.close()
