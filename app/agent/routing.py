from app.agent.state import SOCState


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