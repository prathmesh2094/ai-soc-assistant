from typing import Literal
from pydantic import BaseModel,Field,ConfigDict,model_validator

PriorityLevel = Literal["low","medium","high","critical",]

class PriorityBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity_score: int = Field(ge=0, le=30)
    authentication_score: int = Field(ge=0, le=30)
    ml_score: int = Field(ge=0, le=20)
    recurrence_score: int = Field(ge=0, le=20)

class AuthenticationPriorityBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")
    authentication_score: int = Field(ge=0, le=35)
    ml_score: int = Field( ge=0, le=30)
    recurrence_score: int = Field(ge=0, le=20)
    behavioural_score: int = Field( ge=0, le=15)

class PriorityResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    score: int = Field(ge=0, le=100)
    priority: PriorityLevel
    breakdown: PriorityBreakdown | AuthenticationPriorityBreakdown
    reasons: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    requires_human_review: bool = False
        
    @model_validator(mode="after")
    def validate_priority_consistency(self):

        expected_score = sum( self.breakdown.model_dump().values())

        if self.score != expected_score:
            raise ValueError(
                "Priority score does not match its breakdown."
            )

        if self.score >= 80:
            expected_priority = "critical"

        elif self.score >= 60:
            expected_priority = "high"

        elif self.score >= 30:
            expected_priority = "medium"

        else:
            expected_priority = "low"

        if self.priority != expected_priority:
            raise ValueError(
                "Priority level does not match its score."
            )

        if (
            self.priority == "critical"
            and not self.requires_human_review
        ):
            raise ValueError(
                "Critical incidents require human review."
            )

        return self

class FinalPriorityResult(PriorityResult):

    initial_score: int = Field(ge=0, le=100)

    initial_priority: PriorityLevel

    investigation_verdict: Literal[
        "supported",
        "contradicted",
        "inconclusive",
    ]

    reassessment_reasons: list[str] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_reassessment(self):

        if self.score != self.initial_score:
            raise ValueError(
                "Score adjustment is not supported "
                "by the current priority policy."
            )

        if self.priority != self.initial_priority:
            raise ValueError(
                "Priority adjustment is not supported "
                "by the current priority policy."
            )

        if (
            self.investigation_verdict
            in ("contradicted", "inconclusive")
            and not self.requires_human_review
        ):
            raise ValueError(
                "Uncertain or contradictory findings "
                "require human review."
            )

        return self