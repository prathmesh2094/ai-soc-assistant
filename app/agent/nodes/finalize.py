import logging
from datetime import datetime, timezone
from app.agent.state import SOCState
from app.schemas.report import MultiAgentReportSchema
from app.schemas.validation import ValidationResult
from app.schemas.priority import  PriorityResult, FinalPriorityResult


logger = logging.getLogger(__name__)

def finalize_investigation(state: SOCState,) -> dict:

    try:

        if (
            state.get("investigation_status")
            != "investigation_complete"
        ):
            raise ValueError(
                "Investigation is incomplete."
            )

        if (
            state.get("report_status")
            != "report_generated"
        ):
            raise ValueError(
                "Report generation is incomplete."
            )

        if (
            state.get("validation_status")
            != "semantic_passed"
        ):
            raise ValueError(
                "Report validation is incomplete."
            )

        if (
            state.get("priority_status")
            != "final_assigned"
        ):
            raise ValueError(
                "Final priority is unavailable."
            )

        # Validate the report.
        report = MultiAgentReportSchema.model_validate(
            state.get("investigation_report", {})
        )

        incident_id = state.get("incident_id")

        if (
            not incident_id
            or report.incident_id != incident_id
        ):
            raise ValueError(
                "Incident identity mismatch."
            )

        # Validate the validation result.
        validation = ValidationResult.model_validate(
            state.get("validation_result", {})
        )

        if validation.status != "passed":
            raise ValueError(
                "Report validation was unsuccessful."
            )

        # Validate both priority results.
        initial_priority = PriorityResult.model_validate(
            state.get("initial_priority", {})
        )

        final_priority = FinalPriorityResult.model_validate(
            state.get("final_priority", {})
        )

        if (
            final_priority.initial_score
            != initial_priority.score
            or final_priority.initial_priority
            != initial_priority.priority
        ):
            raise ValueError(
                "Priority results are inconsistent."
            )

        if (
            final_priority.investigation_verdict
            != report.verdict
        ):
            raise ValueError(
                "Final priority verdict mismatch."
            )

        # Enforce mandatory human review.
        if (
            state.get("requires_human_review", False)
            or initial_priority.requires_human_review
            or final_priority.requires_human_review
            or validation.issues
            or state.get("intelligence_status")
            == "intelligence_failed"
        ):
            raise ValueError(
                "Mandatory human review cannot be bypassed."
            )

        return {
            "report_status": "report_finalized",
            "finalization_status": "finalized",
            "workflow_status": "completed",
            "completed_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }

    except Exception:

        logger.exception(
            "Investigation finalization failed."
        )

        return {
            "finalization_status": "finalization_failed",
            "workflow_status": "human_review_required",
            "requires_human_review": True,
            "review_reason": (
                "Investigation finalization "
                "safeguards were not satisfied."
            ),
            "limitations": [
                "Automated finalization was unsuccessful."
            ],
        }