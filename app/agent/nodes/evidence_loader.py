import logging

from app.agent.state import SOCState
from app.schemas.evidence import EvidenceRecord
from app.tools.security_tools import (
    get_incident_context,
    get_incident_statistics,
)

logger = logging.getLogger(__name__)

def create_evidence_record(result: dict,evidence_type: str,source: str,) -> EvidenceRecord:

    status = result.get("status")
    limitations = []

    if status == "success":
        if result.get("is_truncated"):
            limitations.append(
                "Only a limited sample of incident "
                "events was retrieved."
            )

        # Count incident records, not individual attempts within an event.
        count = result.get("total_events")
        if type(count) is int and count == 1:
            limitations.append(
                "Only one incident event is recorded. This event alone cannot "
                "establish recurrence across separate events or a login trend."
            )

        if result.get("total_events") == 0:
            status = "no_results"
            limitations.append(
                "No associated security events were found."
            )

        data = result

    else:
        status = (
            "unavailable"
            if status in ("not_found", "unavailable")
            else "error"
        )

        data = None

        limitations.append(
            result.get("message")
            or f"{source}: mandatory evidence unavailable."
        )

    return EvidenceRecord(
        evidence_type=evidence_type,
        source=source,
        collected_by="evidence_loader",
        status=status,
        data=data,
        limitations=limitations,
    )

def execute_evidence_tool(evidence_tool,incident_id: str,) -> dict:

    try:
        result = evidence_tool.invoke(
            {"incident_id": incident_id}
        )

        if not isinstance(result, dict):
            raise TypeError("Invalid tool response")

        return result

    except Exception:
        logger.exception(
            "Evidence tool execution failed: %s",
            evidence_tool.name,
        )

        return {
            "status": "error",
            "message": (
                f"{evidence_tool.name} execution failed."
            ),
        }

def load_incident_evidence(state: SOCState) -> dict:

    incident_id = state.get("incident_id")

    if not incident_id:
        return {
            "incident_context": {},
            "incident_statistics": {},
            "investigation_status": "evidence_failed",
            "limitations": [
                "Incident ID was not provided."
            ],
        }

    # 1. Execute mandatory tools
    context = execute_evidence_tool(get_incident_context,incident_id,)

    statistics = execute_evidence_tool(
        get_incident_statistics,
        incident_id,
    )

    # 2. Create evidence records
    context_evidence = create_evidence_record(
        result=context,
        evidence_type="incident",
        source="get_incident_context",
    )

    statistics_evidence = create_evidence_record(
        result=statistics,
        evidence_type="statistical",
        source="get_incident_statistics",
    )

    # 3. Prepare evidence registry update
    evidence_registry = {
        record.evidence_id: record.model_dump(mode="json")
        for record in (
            context_evidence,
            statistics_evidence,
        )
    }

    # 4. Collect limitations
    limitations = list(dict.fromkeys(
        context_evidence.limitations
        + statistics_evidence.limitations
    ))

    # 5. Determine evidence collection status
    evidence_available = (
        context_evidence.status == "success"
        and statistics_evidence.status == "success"
    )

    # 6. Return partial state update
    return {
        "incident_context": context,
        "incident_statistics": statistics,
        "evidence_registry": evidence_registry,
        "limitations": limitations,
        "investigation_status": (
            "evidence_loaded"
            if evidence_available
            else "evidence_failed"
        ),
    }