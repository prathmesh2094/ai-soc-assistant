import logging
from pydantic import ValidationError
from app.agent.state import SOCState
from app.schemas.report import MultiAgentReportSchema
from app.schemas.evidence import EvidenceRecord
from app.schemas.validation import ValidationIssue,ValidationResult

logger = logging.getLogger(__name__)

def create_validation_issue(issue_type: str,field_path: str,description: str,suggested_correction: str,evidence_ids: list[str] | None = None, severity: str = "error",) -> ValidationIssue:

    return ValidationIssue(
        issue_type=issue_type,
        severity=severity,
        field_path=field_path,
        description=description,
        evidence_ids=evidence_ids or [],
        suggested_correction=suggested_correction,
    )

def validate_incident_identity(report: MultiAgentReportSchema,state: SOCState,) -> list[ValidationIssue]:

    issues = []

    incident_id = state.get("incident_id")

    if not incident_id or report.incident_id != incident_id:

        issues.append(
            create_validation_issue(
                issue_type="inconsistent_verdict",
                field_path="incident_id",
                description=(
                    "Report incident ID does not match "
                    "the current incident."
                ),
                suggested_correction=(
                    "Use the incident ID supplied "
                    "in the original state."
                ),
                severity="critical",
            )
        )

    return issues

def validate_evidence_references( evidence_ids: list[str], evidence_registry: dict, field_path: str, require_successful_evidence: bool = False, require_incident_support: bool = False,) -> list[ValidationIssue]:

    issues = []
    successful_evidence_found = False
    # Track successful evidence other than
    # retrieved background knowledge.
    non_knowledge_evidence_found = False

    for evidence_id in evidence_ids:

        # 1. Check whether evidence exists
        if evidence_id not in evidence_registry:

            issues.append(
                create_validation_issue(
                    issue_type="invalid_reference",
                    field_path=field_path,
                    description=(
                        f"Evidence ID {evidence_id} "
                        "does not exist in the registry."
                    ),
                    suggested_correction=(
                        "Reference only registered "
                        "evidence IDs."
                    ),
                    evidence_ids=[evidence_id],
                )
            )

            continue

        # 2. Validate evidence record structure
        try:

            evidence = EvidenceRecord.model_validate(
                evidence_registry[evidence_id]
            )

            if evidence.evidence_id != evidence_id:
                raise ValueError(
                    "Evidence identifier mismatch."
                )

        except (ValidationError, ValueError):

            issues.append(
                create_validation_issue(
                    issue_type="invalid_reference",
                    field_path=field_path,
                    description=(
                        "Referenced evidence record "
                        "is structurally invalid."
                    ),
                    suggested_correction=(
                        "Use a valid registered "
                        "evidence record."
                    ),
                    evidence_ids=[evidence_id],
                )
            )

            continue

        # 3. Track successfully collected evidence
        if evidence.status == "success":

            successful_evidence_found = True

            # Retrieved guidance alone cannot
            # establish incident-specific facts.
            if evidence.evidence_type != "retrieved_knowledge":

                non_knowledge_evidence_found = True

    # Check the full citation set so order cannot change the outcome.
    # 4. Verify supporting evidence availability
    if (
        require_successful_evidence
        and not successful_evidence_found
    ):

        issues.append(
            create_validation_issue(
                issue_type="unsupported_claim",
                field_path=field_path,
                description=(
                    "No successfully retrieved evidence "
                    "supports this inference or recommendation."
                ),
                suggested_correction=(
                    "Use successfully retrieved evidence "
                    "or acknowledge the uncertainty."
                ),
                evidence_ids=evidence_ids,
            )
        )

    # 5. Reject incident claims supported
    # exclusively by retrieved knowledge
    if (
        require_incident_support
        and successful_evidence_found
        and not non_knowledge_evidence_found
    ):

        issues.append(
            create_validation_issue(
                issue_type="unsupported_claim",
                field_path=field_path,
                description=(
                    "Retrieved security knowledge alone "
                    "cannot establish incident-specific facts."
                ),
                suggested_correction=(
                    "Reference successful incident evidence "
                    "or omit the claim and describe the gap in limitations."
                ),
                evidence_ids=evidence_ids,
            )
        )

    return issues

def validate_report_findings( report: MultiAgentReportSchema, evidence_registry: dict,) -> list[ValidationIssue]:
    """Validate evidence supporting report findings."""

    issues = []

    for index, finding in enumerate(report.findings):

        field_path = (
            f"findings[{index}].evidence_ids"
        )

        # Observations and inferences require
        # successful supporting evidence.
        issues.extend(
            validate_evidence_references(
                evidence_ids=finding.evidence_ids,
                evidence_registry=evidence_registry,
                field_path=field_path,
                require_successful_evidence=True,
                require_incident_support=True,
            )
        )

    return issues

def validate_report_recommendations(report: MultiAgentReportSchema,evidence_registry: dict,) -> list[ValidationIssue]:

    issues = []

    for index, recommendation in enumerate(
        report.recommended_actions
    ):

        field_path = (
            f"recommended_actions[{index}].evidence_ids"
        )

        issues.extend(
            validate_evidence_references(
                evidence_ids=recommendation.evidence_ids,
                evidence_registry=evidence_registry,
                field_path=field_path,
                require_successful_evidence=True,
            )
        )

    return issues

def validate_evidence_sources( report: MultiAgentReportSchema, evidence_registry: dict,) -> list[ValidationIssue]:

    issues = []

    referenced_ids = set()

    # Collect finding references
    for finding in report.findings:

        referenced_ids.update(
            finding.evidence_ids
        )

    # Collect recommendation references
    for recommendation in report.recommended_actions:

        referenced_ids.update(
            recommendation.evidence_ids
        )

    declared_ids = set(report.evidence_sources)

    # 1. Validate declared evidence sources
    issues.extend(
        validate_evidence_references(
            evidence_ids=report.evidence_sources,
            evidence_registry=evidence_registry,
            field_path="evidence_sources",
        )
    )

    # 2. Detect missing references
    missing_ids = referenced_ids - declared_ids

    if missing_ids:

        issues.append(
            create_validation_issue(
                issue_type="invalid_reference",
                field_path="evidence_sources",
                description=(
                    "Some referenced evidence IDs "
                    "are missing from evidence_sources."
                ),
                suggested_correction=(
                    "Include all referenced evidence "
                    "IDs in evidence_sources."
                ),
                evidence_ids=sorted(missing_ids),
            )
        )

    return issues

def validate_report_deterministically( state: SOCState,) -> dict:

    issues = []

    try:

        # 1. Validate report generation status
        if state.get("report_status") != "report_generated":

            raise ValueError(
                "Report generation is incomplete."
            )

        # 2. Validate report schema
        report = MultiAgentReportSchema.model_validate(
            state.get("investigation_report", {})
        )

        evidence_registry = state.get(
            "evidence_registry", {}
        )

        if not evidence_registry:

            raise ValueError(
                "Evidence registry is unavailable."
            )

        # 3. Validate incident identity
        # A retry must not hide the same rejected assertion behind a new label.
        history = state.get("validation_history") or []
        if history and state.get("report_retry_count", 0):
            previous = history[-1]
            old = previous.get("rejected_report", {}).get("findings", [])
            for issue in previous.get("validation_result", {}).get("issues", []):
                if issue.get("issue_type") != "unsupported_claim":
                    continue
                for i, item in enumerate(old):
                    field = f"findings[{i}]"
                    path = issue.get("field_path", "")
                    if path != field and not path.startswith(field + "."):
                        continue
                    groups = [("limitations", report.limitations)]
                    groups.extend((f"findings[{j}].limitations", f.limitations)
                                  for j, f in enumerate(report.findings))
                    for location, entries in groups:
                        for k, entry in enumerate(entries):
                            if entry.strip().casefold() == item["claim"].strip().casefold():
                                issues.append(create_validation_issue(
                                    "unsupported_claim", f"{location}[{k}]",
                                    "Rejected assertion retained in limitations.",
                                    "Describe the missing evidence instead.",
                                ))

        issues.extend(
            validate_incident_identity(report, state)
        )

        # 4. Validate findings
        issues.extend(
            validate_report_findings(
                report,
                evidence_registry,
            )
        )

        # 5. Validate recommendations
        issues.extend(
            validate_report_recommendations(
                report,
                evidence_registry,
            )
        )

        # 6. Validate evidence sources
        issues.extend(
            validate_evidence_sources(
                report,
                evidence_registry,
            )
        )

    except (ValidationError, ValueError):

        issues.append(
            create_validation_issue(
                issue_type="schema_error",
                field_path="investigation_report",
                description=(
                    "Report or mandatory validation "
                    "inputs are invalid."
                ),
                suggested_correction=(
                    "Verify report structure and "
                    "required investigation inputs."
                ),
            )
        )

    except Exception:

        logger.exception(
            "Deterministic validation execution failed"
        )

        result = ValidationResult(
            status="inconclusive",
            summary=(
                "Deterministic validation could "
                "not be completed."
            ),
            issues=issues,
        )

        return {
            "validation_result":
                result.model_dump(mode="json"),

            "validation_status":
                "validation_failed",

            "validation_errors": [
                "Deterministic validation execution failed."
            ],
        }

    # 7. Identify blocking issues
    blocking_issues = [
        issue
        for issue in issues
        if issue.severity in ("error", "critical")
    ]

    # 8. Determine validation result
    if blocking_issues:

        result = ValidationResult(
            status="failed",
            summary=(
                "Report failed deterministic validation."
            ),
            issues=issues,
        )

        status = "deterministic_failed"

    else:

        result = ValidationResult(
            status="passed",
            summary=(
                "Report passed deterministic validation."
            ),
            issues=issues,
        )

        status = "deterministic_passed"

    # 9. Return state updates
    return {
        "validation_result":
            result.model_dump(mode="json"),

        "validation_status":
            status,

        "validation_errors": [
            issue.description
            for issue in blocking_issues
        ],
    }
