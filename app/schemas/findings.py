from typing import Literal
from pydantic import BaseModel,Field,ConfigDict,model_validator



FindingType = Literal[
    "observation",
    "inference",
    "unknown"
]


FindingConfidence = Literal[
    "low",
    "medium",
    "high"
]


class EvidenceBackedFinding(BaseModel):

    model_config = ConfigDict(extra="forbid")

    claim: str = Field(min_length=5)

    finding_type: FindingType

    evidence_ids: list[str] = Field(
        default_factory=list
    )

    confidence: FindingConfidence

    limitations: list[str] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_finding(self):

        if self.finding_type in (
            "observation",
            "inference"
        ):

            if not self.evidence_ids:
                raise ValueError(
                    "Findings must reference evidence"
                )

        if self.finding_type == "unknown":

            if self.confidence != "low":
                raise ValueError(
                    "Unknown findings require low confidence"
                )

            if not any(item.strip() for item in self.limitations):
                raise ValueError(
                    "Unknown findings require a limitation"
                )

        return self

InvestigationVerdict = Literal[
    "supported",
    "contradicted",
    "inconclusive"
]


class InvestigationFindings(BaseModel):

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=10)

    findings: list[EvidenceBackedFinding] = Field(
        default_factory=list
    )

    verdict: InvestigationVerdict

    suspected_threat: str | None = None

    limitations: list[str] = Field(
        default_factory=list
    )

    requires_threat_intelligence: bool

    intelligence_reason: str | None = None

    @model_validator(mode="after")
    def validate_investigation(self):

        if self.verdict in (
            "supported",
            "contradicted"
        ):

            if not any(
                finding.finding_type in (
                    "observation",
                    "inference"
                )
                for finding in self.findings
            ):
                raise ValueError(
                    "Verdict requires evidence-backed findings"
                )

        if self.verdict == "inconclusive":

            if not any(
                item.strip() for item in self.limitations
            ):
                raise ValueError(
                    "Inconclusive verdict requires limitations"
                )

        if self.requires_threat_intelligence:

            if not self.intelligence_reason or not (
                self.intelligence_reason.strip()
            ):
                raise ValueError(
                    "Intelligence request requires a reason"
                )

        return self

class EvidenceBackedRecommendation(BaseModel):

    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=5)

    rationale: str = Field(min_length=10)

    evidence_ids: list[str] = Field(min_length=1)

IntelligenceStatus = Literal[
    "complete",
    "partial",
    "unavailable",
    "not_applicable"
]


class ThreatIntelligenceFindings(BaseModel):

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=10)

    findings: list[EvidenceBackedFinding] = Field(
        default_factory=list
    )

    intelligence_status: IntelligenceStatus

    recommended_actions: list[
        EvidenceBackedRecommendation
    ] = Field(default_factory=list)

    limitations: list[str] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_intelligence(self):

        if self.intelligence_status in (
            "partial",
            "unavailable",
            "not_applicable"
        ):

            if not any(
                item.strip() for item in self.limitations
            ):
                raise ValueError(
                    "Intelligence status requires limitations"
                )

        return self