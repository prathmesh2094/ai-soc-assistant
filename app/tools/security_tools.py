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
import logging

logger = logging.getLogger(__name__)


@tool
def search_ip_history(source_ip: str) -> dict:
    """
    Retrieves the total event count and five most recent
    security events associated with a source IP address.

    Use this tool to investigate historical activity.
    Previous activity alone does not establish malicious intent.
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

        # 6. Construct structured output
        return {
            "status": "success",
            "source_ip": source_ip,
            "total_events": total_events,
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


@tool
def get_incident_context(incident_id: str) -> dict:
    """
    Retrieves incident details and up to ten recent
    security events associated with a specific incident.

    Use this tool to obtain incident-specific evidence.
    Returned events are a limited sample, not the
    complete incident history.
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


@tool
def get_incident_statistics(incident_id: str) -> dict:
    """
    Calculates aggregate statistics across all security
    events associated with a specific incident.

    Use this tool for incident-wide numerical analysis.
    ML predictions represent model estimates, not
    confirmed attack classifications.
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
