
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional, Literal
from app.schemas.findings import EvidenceBackedFinding, EvidenceBackedRecommendation, InvestigationVerdict
from pydantic import model_validator

class MultiAgentReportSchema(BaseModel):

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)

    summary: str = Field(min_length=10)

    suspected_threat: str | None = None

    verdict: InvestigationVerdict

    findings: list[EvidenceBackedFinding] = Field(
        default_factory=list
    )

    threat_assessment: str = Field(min_length=10)

    recommended_actions: list[
        EvidenceBackedRecommendation
    ] = Field(default_factory=list)

    evidence_sources: list[str] = Field(
        default_factory=list
    )

    limitations: list[str] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_report(self):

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
                item.strip()
                for item in self.limitations
            ):
                raise ValueError(
                    "Inconclusive report requires limitations"
                )

        return self

# ============================================================
# 1. INVESTIGATION DETAILS SCHEMA
# ============================================================

# Defines the internal structure of the investigation.
# Replaces the previous unrestricted Dict[str, Any].

class InvestigationDetails(BaseModel):

    # Reject fields that are not defined in this schema.
    model_config = ConfigDict(extra="forbid")

    # Authentication-related findings.
    # None means authentication evidence is unavailable
    # or insufficient to produce a reliable finding.
    authentication_findings: Optional[str] = Field(
        description=(
            "Summarize authentication-related evidence, "
            "including failed login attempts when available. "
            "Return null if evidence is unavailable or insufficient."
        )
    )

    # Network-related findings.
    network_findings: Optional[str] = Field(
        description=(
            "Summarize available network activity evidence. "
            "Return null if network evidence is unavailable "
            "or insufficient."
        )
    )

    # External threat intelligence findings.
    # An unavailable reputation service does not mean
    # that an IP address is safe or malicious.
    threat_intelligence_findings: Optional[str] = Field(
        description=(
            "Summarize available external threat intelligence. "
            "Return null if reliable threat intelligence "
            "is unavailable."
        )
    )

    # Historical activity associated with the incident.
    historical_activity_findings: Optional[str] = Field(
        description=(
            "Summarize relevant historical activity retrieved "
            "from security records. Return null if historical "
            "evidence is unavailable or insufficient."
        )
    )

    # Overall assessment based on collected evidence.
    threat_assessment: str = Field(
        min_length=10,
        description=(
            "Explain whether the collected evidence supports "
            "or contradicts the ML threat prediction. "
            "Clearly acknowledge uncertainty. "
            "Do not treat ML predictions as confirmed attacks."
        )
    )

    # Restrict the verdict to three predefined values.
    verdict: Literal[
        "supported",
        "contradicted",
        "inconclusive"
    ] = Field(
        description=(
            "Use supported when evidence supports the prediction, "
            "contradicted when evidence conflicts with it, "
            "and inconclusive when evidence is insufficient or mixed."
        )
    )


# ============================================================
# 2. COMPLETE INVESTIGATION REPORT SCHEMA
# ============================================================

class InvestigationReportSchema(BaseModel):

    # Reject unexpected top-level fields.
    model_config = ConfigDict(extra="forbid")

    # Human-readable summary of the investigation.
    summary: str = Field(
        min_length=10,
        description=(
            "Provide a concise summary of the incident "
            "and the main investigation findings."
        )
    )

    # Nested Pydantic model containing structured findings.
    investigation: InvestigationDetails

    # Recommended actions for the human SOC analyst.
    # These are recommendations, not automatic executions.
    recommended_actions: List[str] = Field(
        default_factory=list,
        description=(
            "Provide actionable recommendations based on "
            "the available evidence."
        )
    )

    # References to evidence actually collected or retrieved.
    # Factual citation verification will be implemented
    # separately in the evidence validation node.
    evidence_sources: List[str] = Field(
        default_factory=list,
        description=(
            "List references to evidence sources actually used "
            "during the investigation. Do not invent sources."
        )
    )

    # Explicitly record missing evidence, unavailable tools
    # and uncertainty in the investigation.
    limitations: List[str] = Field(
        default_factory=list,
        description=(
            "List missing evidence, unavailable services, "
            "incomplete records and investigation uncertainties."
        )
    )
