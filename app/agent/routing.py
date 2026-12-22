from app.agent.state import SOCState
from app.schemas.findings import InvestigationFindings
from app.schemas.priority import PriorityResult,FinalPriorityResult

MAX_REPORT_RETRIES = 2

def route_after_investigation(state: SOCState) -> str:

    status = state.get("investigation_status")

    if status == "investigating":
        return "tools"

    if status == "analysis_complete":
        return "findings"

    return "failure"


def route_after_investigation_tools(state: SOCState) -> str:

    if state.get("investigation_status") == "investigating":
        return "investigator"

    return "failure"

def route_after_intelligence(state: SOCState) -> str:

    status = state.get("intelligence_status")

    if status == "collecting_intelligence":
        return "tools"

    if status == "intelligence_analysis_complete":
        return "findings"

    return "failure"

def route_after_intelligence_tools(state: SOCState) -> str:

    status = state.get("intelligence_status")

    if status == "collecting_intelligence":
        return "intelligence"

    return "failure"

def route_after_report_generation(state: SOCState,) -> str:

    if state.get("report_status") == "report_generated":
        return "deterministic_validation"

    return "human_review"

def route_after_deterministic_validation(state: SOCState,) -> str:

    status = state.get("validation_status")

    retries = state.get("report_retry_count", 0)

    if status == "deterministic_passed":
        return "semantic_validation"

    if status == "deterministic_failed":

        if retries < MAX_REPORT_RETRIES:
            return "correction"

    return "human_review"

def route_after_semantic_validation(state: SOCState,) -> str:

    status = state.get("validation_status")

    retries = state.get("report_retry_count", 0)

    if status == "semantic_passed":
        return "final_priority"

    if status == "semantic_failed":

        if retries < MAX_REPORT_RETRIES:
            return "correction"

    return "human_review"

def route_after_report_correction(state: SOCState,) -> str:

    if state.get("report_status") == (
        "correction_pending"
    ):

        return "report_generator"

    return "human_review"

def route_after_evidence_loading(state: SOCState,) -> str:

    if (state.get("investigation_status")== "evidence_loaded"):
        return "initial_priority"

    return "human_review"

def route_after_initial_priority(state: SOCState,) -> str:

    if (state.get("priority_status")== "initial_assigned"):
        return "investigator"

    return "human_review"

def route_after_investigation_findings(state: SOCState,) -> str:

    if (state.get("investigation_status")!= "investigation_complete"):
        return "human_review"

    try:

        findings = InvestigationFindings.model_validate(
            state.get("investigation_findings", {})
        )

        priority = PriorityResult.model_validate(
            state.get("initial_priority", {})
        )

    except (ValueError, TypeError):

        return "human_review"

    if priority.priority in ("high", "critical"):
        return "threat_intelligence"

    if findings.requires_threat_intelligence:
        return "threat_intelligence"

    if findings.verdict == "inconclusive":
        return "threat_intelligence"

    if (priority.requires_human_review or state.get("requires_human_review", False)):
        return "threat_intelligence"

    return "skip_intelligence"

def route_after_final_priority(state: SOCState,) -> str:

    if (
        state.get("priority_status")
        != "final_assigned"
    ):
        return "human_review"

    try:

        result = FinalPriorityResult.model_validate(
            state.get("final_priority", {})
        )

    except (ValueError, TypeError):

        return "human_review"

    if (
        result.requires_human_review
        or state.get("requires_human_review", False)
    ):
        return "human_review"

    return "finalize"

def route_after_intelligence_findings( state: SOCState,) -> str:

    if (
        state.get("intelligence_status")
        == "intelligence_complete"
    ):
        return "report_generator"

    return "intelligence_failure"

def route_after_finalization( state: SOCState,) -> str:

    if (
        state.get("finalization_status") == "finalized"
        and state.get("workflow_status") == "completed"
        and not state.get("requires_human_review", False)
    ):
        return "end"

    return "human_review"