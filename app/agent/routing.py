from app.agent.state import SOCState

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
        return "finalize"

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