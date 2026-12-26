import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator

class RiskConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    medium_threshold: float = Field(default=0.05, ge=0, le=1)
    high_threshold: float = Field(default=0.60, ge=0, le=1)

    @model_validator(mode="after")
    def check_order(self):
        if self.medium_threshold >= self.high_threshold:
            raise ValueError("Medium threshold must be lower than high threshold")
        return self


def classify_risk(score, config):
    if not np.isfinite(score) or not 0 <= score <= 1:
        raise ValueError("Expected a finite score between 0 and 1")
    if score >= config.high_threshold:
        return "high"
    return "medium" if score >= config.medium_threshold else "low"


