from app.agent.state import SOCState


def skip_threat_intelligence(state: SOCState,) -> dict:

    return {
        "intelligence_status": "intelligence_skipped",
        "threat_intelligence_findings": {},
    }


def handle_intelligence_failure(state: SOCState,) -> dict:

    return {
        "intelligence_status": "intelligence_failed",
        "threat_intelligence_findings": {},
        "requires_human_review": True,
        "limitations": [
            "Threat intelligence enrichment "
            "could not be completed."
        ],
    }