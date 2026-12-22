from datetime import datetime, timezone

from app.agent.state import SOCState


def require_human_review(state: SOCState,) -> dict:

    investigation_status = state.get("investigation_status", "unknown")

    intelligence_status = state.get( "intelligence_status", "unknown")

    validation_status = state.get("validation_status", "unknown")

    report_status = state.get( "report_status", "unknown")

    priority_status = state.get("priority_status", "unknown")

    final_priority = state.get("final_priority", {})

    # Preserve an existing specific reason.
    if state.get("review_reason"):
        reason = state["review_reason"]

    elif investigation_status == "evidence_failed":

        reason = ("Mandatory incident evidence is unavailable.")

    elif priority_status == "priority_failed":

        reason = ("Incident priority calculation failed.")

    elif investigation_status == "investigation_failed":

        reason = (
            "The Investigation Agent could not "
            "complete its analysis."
        )

    elif report_status == "report_failed":

        reason = ( "Incident report generation failed.")

    elif report_status == "correction_failed":

        reason = ("Report correction could not be completed.")

    elif validation_status == "semantic_inconclusive":

        reason = (
            "Semantic validation could not reach "
            "a reliable conclusion."
        )

    elif validation_status == "validation_failed":

        reason = (  "Report validation execution failed.")

    elif validation_status in ("deterministic_failed","semantic_failed",):

        reason = (
            "The report remains invalid and cannot "
            "be automatically finalized."
        )

    elif final_priority.get("priority") == "critical":

        reason = ( "Critical incidents require analyst review.")

    elif intelligence_status == "intelligence_failed":

        reason = ( "Threat intelligence enrichment failed.")

    elif final_priority.get("requires_human_review"):

        reasons = final_priority.get( "reassessment_reasons", [])

        reason = ( " ".join(reasons) or "Final priority requires analyst review.")

    else:

        reason = (
            "Automated investigation requires "
            "human assessment."
        )

    return {
        "report_status": "human_review_required",
        "workflow_status": "human_review_required",
        "requires_human_review": True,
        "review_reason": reason,
        "completed_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }