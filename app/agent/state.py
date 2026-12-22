from typing import TypedDict, Annotated, Literal
from copy import deepcopy
from typing import Any

from app.schemas.evidence import EvidenceRecord

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


def merge_limitations(
    existing: list[str],
    new: list[str]
) -> list[str]:

    return list(dict.fromkeys(existing + new))

def merge_evidence(
    existing: dict[str, dict[str, Any]],
    new: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:

    merged = deepcopy(existing)

    for evidence_id, record in new.items():

        # 1. Validate the evidence record
        validated = EvidenceRecord.model_validate(record)

        # 2. Check evidence ID consistency
        if evidence_id != validated.evidence_id:
            raise ValueError(
                f"Evidence ID mismatch: {evidence_id}"
            )

        # 3. Convert into a serializable dictionary
        normalized = validated.model_dump(mode="json")

        # 4. Handle existing evidence
        if evidence_id in merged:

            if merged[evidence_id] != normalized:
                raise ValueError(
                    f"Conflicting evidence ID: {evidence_id}"
                )

            continue

        # 5. Register new evidence
        merged[evidence_id] = normalized

    return merged

class SOCState(TypedDict, total=False):

    # 1. Incident information
    incident_id: str
    incident_context: dict
    incident_statistics: dict
    intelligence_status: str
    initial_priority: dict
    final_priority: dict
    priority_status: str
    requires_human_review: bool
    workflow_status: str
    finalization_status: str
    completed_at: str

    # 2. Evidence management
    evidence_registry: Annotated[ dict[str, dict[str, Any]] ,merge_evidence]

    limitations: Annotated[
        list[str], merge_limitations
    ]

    # 3. Agent message histories
    investigation_messages: Annotated[
        list[BaseMessage], add_messages
    ]

    intelligence_messages: Annotated[
        list[BaseMessage], add_messages
    ]

    # 4. Agent findings
    investigation_findings: dict
    threat_intelligence_findings: dict

    # 5. Reporting and validation
    investigation_report: dict
    validation_result: dict
    validation_errors: list[str]
    report_status: str
    validation_status: str
    validation_history: list[dict]
    review_reason: str

    # 6. Execution control
    priority: Literal["low", "medium", "high", "critical"]

    investigation_rounds: int
    intelligence_rounds: int
    report_retry_count: int
    investigation_status: str