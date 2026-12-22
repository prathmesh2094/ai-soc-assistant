import logging
from app.agent.state import SOCState
from app.schemas.priority import PriorityResult
from app.services.priority_service import calculate_initial_priority,calculate_final_priority


logger = logging.getLogger(__name__)

def assign_initial_priority(state: SOCState,) -> dict:

    try:

        if (
            state.get("investigation_status")
            != "evidence_loaded"
        ):
            raise ValueError(
                "Mandatory evidence has not been loaded."
            )

        result = calculate_initial_priority(
            incident_context=state.get(
                "incident_context", {}
            ),
            incident_statistics=state.get(
                "incident_statistics", {}
            ),
        )

        return {
            "initial_priority": result.model_dump(
                mode="json"
            ),
            "priority": result.priority,
            "priority_status": "initial_assigned",
            "requires_human_review": (
                state.get("requires_human_review", False)
                or result.requires_human_review
            ),
            "limitations": result.limitations,
        }

    except Exception:

        logger.exception(
            "Initial priority calculation failed."
        )

        return {
            "priority_status": "priority_failed",
            "requires_human_review": True,
            "review_reason": (
                "Initial priority could not be calculated."
            ),
            "limitations": [
                "Initial priority calculation failed."
            ],
        }

def assign_final_priority(state: SOCState,) -> dict:

    try:

        initial_priority = PriorityResult.model_validate(
            state.get("initial_priority", {})
        )

        report = state.get(
            "investigation_report", {}
        )

        if report.get("incident_id") != state.get(
            "incident_id"
        ):
            raise ValueError(
                "Report incident identity mismatch."
            )

        result = calculate_final_priority(
            initial_priority=initial_priority,
            investigation_report=report,
            validation_result=state.get(
                "validation_result", {}
            ),
            validation_status=state.get(
                "validation_status", ""
            ),
        )

        return {
            "final_priority": result.model_dump(
                mode="json"
            ),
            "priority": result.priority,
            "priority_status": "final_assigned",
            "requires_human_review": (
                state.get("requires_human_review", False)
                or result.requires_human_review
            ),
        }

    except Exception:

        logger.exception(
            "Final priority calculation failed."
        )

        return {
            "priority_status": "priority_failed",
            "requires_human_review": True,
            "review_reason": (
                "Final priority could not be calculated."
            ),
            "limitations": [
                "Final priority calculation failed."
            ],
        }