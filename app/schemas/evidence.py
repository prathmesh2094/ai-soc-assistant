from datetime import datetime, timezone
from typing import Literal, Any
from uuid import uuid4

from pydantic import (
    BaseModel,
    Field,
    ConfigDict,
    model_validator
)


EvidenceType = Literal[
    "incident",
    "statistical",
    "historical",
    "threat_intelligence",
    "retrieved_knowledge"
]


EvidenceStatus = Literal[
    "success",
    "no_results",
    "error",
    "unavailable",
    "not_applicable"
]


EvidenceCollector = Literal[
    "evidence_loader",
    "investigation_agent",
    "threat_intelligence_agent"
]


def generate_evidence_id() -> str:
    return f"ev_{uuid4().hex}"


class EvidenceRecord(BaseModel):

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(
        default_factory=generate_evidence_id,
        min_length=1
    )

    evidence_type: EvidenceType

    source: str = Field(min_length=1)

    collected_by: EvidenceCollector

    status: EvidenceStatus

    data: dict[str, Any] | None = None

    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    limitations: list[str] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_evidence(self):

        if self.status in ("success", "no_results"):

            if self.data is None:
                raise ValueError(
                    "Retrieved data is required"
                )

            if self.status == "success" and not self.data:
                raise ValueError(
                    "Successful evidence cannot be empty"
                )

        elif self.status in (
            "error",
            "unavailable",
            "not_applicable"
        ):

            if self.data is not None:
                raise ValueError(
                    "Unavailable evidence must have data=None"
                )

            if not any(
                item.strip() for item in self.limitations
            ):
                raise ValueError(
                    "An explanatory limitation is required"
                )

        return self