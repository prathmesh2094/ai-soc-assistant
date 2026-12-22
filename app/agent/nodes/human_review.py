from app.agent.state import SOCState


def require_human_review(state: SOCState,) -> dict:

    validation_status = state.get("validation_status", "unknown")

    report_status = state.get("report_status", "unknown")

    if state.get("review_reason"):
        reason = state["review_reason"]
    elif report_status == "report_failed":
        reason = ("Incident report generation failed.")

    elif validation_status == "semantic_inconclusive":
        reason = (
            "Semantic validation could not "
            "reach a reliable conclusion."
        )

    elif validation_status == "validation_failed":
        reason = ("Report validation execution failed.")

    elif validation_status in ("deterministic_failed","semantic_failed",):
        reason = (
            "Report remains invalid after "
            "the permitted correction attempts.")

    else:
        reason = (
            "Automated report processing "
            "could not be completed safely."
        )

    return {
        "report_status": "human_review_required",

        "review_reason": reason,
    }