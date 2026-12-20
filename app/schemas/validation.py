from typing import Literal

from pydantic import BaseModel, Field, ConfigDict,model_validator


ValidationIssueType = Literal[
    "schema_error",
    "invalid_reference",
    "unsupported_claim",
    "contradiction",
    "missing_limitation",
    "overstated_confidence",
    "inappropriate_recommendation",
    "inconsistent_verdict"
]


ValidationSeverity = Literal[
    "warning",
    "error",
    "critical"
]


ValidationStatus = Literal[
    "passed",
    "failed",
    "inconclusive"
]


class ValidationIssue(BaseModel):

    model_config = ConfigDict(extra="forbid")

    issue_type: ValidationIssueType

    severity: ValidationSeverity

    field_path: str = Field(min_length=1)

    description: str = Field(min_length=10)

    evidence_ids: list[str] = Field(
        default_factory=list
    )

    suggested_correction: str = Field(
        min_length=5
    )


class ValidationResult(BaseModel):

    model_config = ConfigDict(extra="forbid")

    status: ValidationStatus

    summary: str = Field(min_length=10)

    issues: list[ValidationIssue] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_result(self):

        blocking_issues = [
            issue
            for issue in self.issues
            if issue.severity in (
                "error",
                "critical"
            )
        ]

        if self.status == "passed" and blocking_issues:
            raise ValueError(
                "Passed validation cannot contain blocking issues"
            )

        if self.status == "failed" and not blocking_issues:
            raise ValueError(
                "Failed validation requires a blocking issue"
            )

        return self