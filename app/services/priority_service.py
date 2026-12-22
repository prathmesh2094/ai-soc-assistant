import math
from app.schemas.priority import PriorityBreakdown,PriorityResult
from app.schemas.priority import FinalPriorityResult
from app.schemas.report import MultiAgentReportSchema
from app.schemas.validation import ValidationResult

def score_event_severity(severity: int) -> int:

    scores = {
        0: 0,
        1: 15,
        2: 30,
    }

    if type(severity) is not int or severity not in scores:
        raise ValueError("Invalid event severity.")

    return scores[severity]

def score_failed_authentication(failed_logins: int,) -> int:

    if type(failed_logins) is not int or failed_logins < 0:
        raise ValueError("Invalid failed login count.")

    if failed_logins >= 50:
        return 30

    if failed_logins >= 20:
        return 20

    if failed_logins >= 10:
        return 10

    if failed_logins >= 5:
        return 5

    return 0

def score_ml_prediction(ml_class: int,confidence: float,) -> int:

    if type(ml_class) is not int or ml_class < 0:
        raise ValueError("Invalid ML class.")

    if not math.isfinite(confidence) or not 0 <= confidence <= 1:
        raise ValueError("Invalid ML confidence.")

    # Assumes class 0 represents benign activity.
    if ml_class == 0:
        return 0

    if confidence >= 0.90:
        return 20

    if confidence >= 0.70:
        return 10

    if confidence >= 0.50:
        return 5

    return 0

def score_incident_recurrence(total_events: int,) -> int:

    if type(total_events) is not int or total_events < 0:
        raise ValueError("Invalid event count.")

    if total_events >= 20:
        return 20

    if total_events >= 10:
        return 15

    if total_events >= 5:
        return 10

    if total_events >= 2:
        return 5

    return 0

def classify_priority_score(score: int) -> str:

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid priority score.")

    if score >= 80:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 30:
        return "medium"

    return "low"

def extract_severity_score(incident_statistics: dict,) -> int:

    distribution = incident_statistics.get("severity_distribution", {})
    scores = []

    for severity, count in distribution.items():

        if type(count) is not int or count < 0:
            raise ValueError(
                "Invalid severity distribution count."
            )

        if count == 0:
            continue

        if str(severity) not in ("0", "1", "2"):
            raise ValueError(
                "Unknown severity value."
            )

        scores.append(
            score_event_severity(int(severity))
        )

    if not scores:
        raise ValueError(
            "Severity evidence is unavailable."
        )

    return max(scores)

def extract_authentication_score(incident_statistics: dict,) -> int:

    authentication = incident_statistics.get(
        "authentication_statistics", {}
    )

    failed_logins = authentication.get(
        "maximum_failed_logins"
    )

    if failed_logins is None:
        raise ValueError(
            "Failed authentication evidence is unavailable."
        )

    return score_failed_authentication(
        failed_logins
    )

def extract_ml_score(incident_context: dict,) -> int:

    events = incident_context.get("events", [])

    scores = []

    for event in events:

        ml_class = event.get("ml_class")
        confidence = event.get("ml_confidence")

        if ml_class is None or confidence is None:
            continue

        if isinstance(confidence, bool):
            raise ValueError("Invalid ML confidence.")

        scores.append(
            score_ml_prediction(
                ml_class,
                float(confidence),
            )
        )

    if not scores:
        raise ValueError(
            "ML prediction evidence is unavailable."
        )

    return max(scores)

def calculate_initial_priority(incident_context: dict,incident_statistics: dict,) -> PriorityResult:

    reasons = []
    limitations = []

    if incident_context.get("status") != "success":
        raise ValueError(
            "Incident context is unavailable."
        )

    if incident_statistics.get("status") != "success":
        raise ValueError(
            "Incident statistics are unavailable."
        )

    incident_id = incident_context.get("incident_id")

    if (
        not incident_id
        or incident_id
        != incident_statistics.get("incident_id")
    ):
        raise ValueError(
            "Incident evidence identity mismatch."
        )

    total_events = incident_statistics.get(
        "total_events"
    )

    if type(total_events) is not int or total_events < 1:
        raise ValueError(
            "Valid incident event count is required."
        )

    if total_events != incident_context.get("total_events"):
        raise ValueError(
            "Incident event counts are inconsistent."
        )

    # Calculate severity score.
    try:
        severity_score = extract_severity_score(
            incident_statistics
        )

    except (ValueError, TypeError):
        severity_score = 0

        limitations.append(
            "Severity evidence is missing or invalid."
        )

    # Calculate authentication score.
    try:
        authentication_score = (
            extract_authentication_score(
                incident_statistics
            )
        )

    except (ValueError, TypeError):
        authentication_score = 0

        limitations.append(
            "Authentication evidence is missing or invalid."
        )

    # Calculate ML score.
    try:
        ml_score = extract_ml_score(
            incident_context
        )

    except (ValueError, TypeError):
        ml_score = 0

        limitations.append(
            "ML prediction evidence is missing or invalid."
        )

    # Calculate recurrence score.
    recurrence_score = score_incident_recurrence(
        total_events
    )

    # Check evidence completeness.
    events = incident_context.get("events", [])

    if (
        incident_context.get("is_truncated")
        or len(events) < total_events
    ):
        limitations.append(
            "ML scoring is based on a limited event sample."
        )

    if any(
        event.get("ml_class") is None
        or event.get("ml_confidence") is None
        for event in events
    ):
        limitations.append(
            "Some events have missing ML predictions."
        )

    # Build the score breakdown.
    breakdown = PriorityBreakdown(
        severity_score=severity_score,
        authentication_score=authentication_score,
        ml_score=ml_score,
        recurrence_score=recurrence_score,
    )

    total_score = (
        severity_score
        + authentication_score
        + ml_score
        + recurrence_score
    )

    priority = classify_priority_score(
        total_score
    )

    reasons.extend([
        f"Severity contribution: {severity_score}/30.",
        f"Authentication contribution: {authentication_score}/30.",
        f"ML prediction contribution: {ml_score}/20.",
        f"Event recurrence contribution: {recurrence_score}/20.",
    ])

    requires_human_review = (
        priority == "critical"
        or bool(limitations)
    )

    return PriorityResult(
        score=total_score,
        priority=priority,
        breakdown=breakdown,
        reasons=reasons,
        limitations=limitations,
        requires_human_review=requires_human_review,
    )

def calculate_final_priority( initial_priority: PriorityResult,investigation_report: dict,validation_result: dict,validation_status: str,) -> FinalPriorityResult:

    # Final priority requires successful validation.
    if validation_status != "semantic_passed":
        raise ValueError(
            "Report has not passed semantic validation."
        )

    validation = ValidationResult.model_validate(
        validation_result
    )

    if validation.status != "passed":
        raise ValueError(
            "Report validation is unsuccessful."
        )

    report = MultiAgentReportSchema.model_validate(
        investigation_report
    )

    reassessment_reasons = []

    requires_human_review = (
        initial_priority.requires_human_review
    )

    if report.verdict == "supported":

        reassessment_reasons.append(
            "The reported threat assessment is "
            "supported by available evidence."
        )

    elif report.verdict == "contradicted":

        requires_human_review = True

        reassessment_reasons.append(
            "The reported threat assessment is "
            "contradicted by available evidence. "
            "Analyst reassessment is required."
        )

    elif report.verdict == "inconclusive":

        requires_human_review = True

        reassessment_reasons.append(
            "Available evidence is insufficient "
            "for a reliable conclusion."
        )

    if validation.issues:

        requires_human_review = True

        reassessment_reasons.append(
            "Validation warnings require analyst review."
        )

    if initial_priority.priority == "critical":

        requires_human_review = True

        reassessment_reasons.append(
            "Critical incidents require human review."
        )

    reassessment_reasons.append(
        "The original numerical score is retained "
        "under the current priority policy."
    )

    limitations = list(dict.fromkeys([
        *initial_priority.limitations,
        *report.limitations,
    ]))

    result_data = initial_priority.model_dump()

    result_data.update({
        "initial_score": initial_priority.score,
        "initial_priority": initial_priority.priority,
        "investigation_verdict": report.verdict,
        "reassessment_reasons": reassessment_reasons,
        "limitations": limitations,
        "requires_human_review": requires_human_review,
    })

    return FinalPriorityResult.model_validate(
        result_data
    )