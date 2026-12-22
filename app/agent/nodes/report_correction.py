import logging
from copy import deepcopy
from app.agent.state import SOCState
from app.agent.routing import MAX_REPORT_RETRIES
from app.schemas.validation import ValidationResult

logger = logging.getLogger(__name__)

def prepare_report_correction(state: SOCState,) -> dict:

    try:

        # 1. Verify validation status
        status = state.get("validation_status")

        if status not in (
            "deterministic_failed",
            "semantic_failed",
        ):
            raise ValueError(
                "Report is not eligible for correction."
            )

        # 2. Verify retry budget
        retries = state.get(
            "report_retry_count", 0
        )

        if retries >= MAX_REPORT_RETRIES:

            raise ValueError(
                "Report correction budget exhausted."
            )

        # 3. Validate feedback structure
        feedback = ValidationResult.model_validate(
            state.get("validation_result", {})
        )

        if feedback.status != "failed":

            raise ValueError(
                "Blocking validation feedback is required."
            )

        # 4. Verify previous report
        previous_report = state.get(
            "investigation_report", {}
        )

        if not previous_report:

            raise ValueError(
                "Previous report is unavailable."
            )

        # 5. Preserve rejected report and feedback
        history = deepcopy(
            state.get("validation_history", [])
        )

        history.append({
            "attempt": retries,
            "validation_stage": status,
            "rejected_report": deepcopy(
                previous_report
            ),
            "validation_result":
                feedback.model_dump(mode="json"),
        })

        # 6. Prepare next correction attempt
        return {
            "report_retry_count": retries + 1,

            "validation_history": history,

            "report_status": "correction_pending",

            "validation_status": "correction_pending",
        }

    except Exception:

        logger.exception(
            "Report correction preparation failed"
        )

        return {
            "report_status": "correction_failed",

            "review_reason": (
                "Report correction could not be prepared."
            ),

            "limitations": [
                "Report correction preparation failed."
            ],
        }