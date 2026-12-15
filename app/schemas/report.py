from pydantic import BaseModel, Field
from typing import List, Any, Dict

class InvestigationReportSchema(BaseModel):
    summary: str = Field(min_length=10)
    investigation: Dict[str, Any]
    recommended_actions: List[str] = Field(default_factory=list)

    # NEW: citations from RAG / tool evidence
    evidence_sources: List[str] = Field(default_factory=list)

    # NEW: explicit uncertainty / missing evidence
    limitations: List[str] = Field(default_factory=list)