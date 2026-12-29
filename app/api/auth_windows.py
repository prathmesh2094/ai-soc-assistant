"""Stateless preview for complete batches. No persistence or investigation side effects."""
import logging
from app.database.connection import SessionLocal
from app.services.authentication_service import  process_authentication_batch, EventConflictError
from datetime import datetime
from functools import lru_cache
from typing import Literal

import pandas as pd
from fastapi import APIRouter, Depends, HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from app.ml.predict_windows import WindowPredictor
logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v2/auth", tags=["Authentication"])


class Attempt(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    event_id: str | int | None = None
    timestamp: AwareDatetime
    source: IPvAnyAddress
    username: str = Field(min_length=1, max_length=256)
    destination_asset: str = Field(min_length=1, max_length=256)
    status: Literal["Success", "Fail"]

    @field_validator("timestamp", "source", mode="before")
    @classmethod
    def require_text(cls, value):
        if not isinstance(value, str) or value.strip().lstrip("+-").replace(".", "", 1).isdigit():
            raise ValueError("Provide an IP address or ISO timestamp with timezone")
        return value

    @field_validator("event_id", mode="before")
    @classmethod
    def normalize_id(cls, value):
        if value is None:
            return None
        if type(value) not in (str, int) or not str(value).strip():
            raise ValueError("Expected a nonempty string or integer ID")
        return str(value).strip()


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[Attempt] = Field(min_length=1, max_length=10000)


class Window(BaseModel):
    window_start: datetime
    source: str
    total_attempts: int
    failed_attempts: int
    successful_attempts: int
    unique_users: int
    unique_destinations: int
    ml_score: float = Field(ge=0, le=1)
    ml_class: Literal[0, 1]
    risk_level: Literal["low", "medium", "high"]
    investigation_candidate: bool
    medium_threshold: float
    high_threshold: float


class Preview(BaseModel):
    total_events: int
    total_windows: int
    investigation_candidates: int
    windows: list[Window]

class IngestionResponse(BaseModel):

    received_events: int
    inserted_events: int
    duplicate_events: int
    processed_windows: int
    investigation_candidates: int
    window_ids: list[str]

    incidents_created: int
    windows_linked: int
    incident_ids: list[str]


@lru_cache(maxsize=1)
def get_predictor():
    return WindowPredictor()


@router.post("/windows/preview", response_model=Preview)
def preview(batch: Batch, predictor: WindowPredictor = Depends(get_predictor)):
    """Submit complete five-minute UTC windows. Separate requests are never combined."""
    rows = [event.model_dump(mode="json", exclude_none=True) for event in batch.events]
    ids = [row.get("event_id") for row in rows]
    if any(i is not None for i in ids) and (None in ids or len(set(ids)) != len(ids)):
        raise HTTPException(422, "Supply unique event IDs for all attempts or omit them all")
    try:
        pd.to_datetime([row["timestamp"] for row in rows], utc=True, format="mixed")
    except (ValueError, OverflowError):
        raise HTTPException(422, "Timestamp outside supported range") from None
    windows = predictor.predict(pd.DataFrame(rows))
    return dict(total_events=len(rows), total_windows=len(windows),
                investigation_candidates=int(windows.investigation_candidate.sum()),
                windows=windows.to_dict(orient="records"))

@router.post("/windows/ingest", response_model=IngestionResponse,)
def ingest_authentication_events( batch: Batch, predictor: WindowPredictor = Depends(get_predictor),):
    """Persist authentication events and update ML predictions."""

    events = []

    for event in batch.events:

        if event.event_id is None:
            raise HTTPException(
                status_code=422,
                detail="Event ID is required for ingestion.",
            )

        row = event.model_dump()

        row["source"] = str(event.source)

        events.append(row)

    try:

        with SessionLocal() as db:

            return process_authentication_batch(
                db, events, predictor
            )

    except EventConflictError as error:

        raise HTTPException(
            status_code=409,
            detail=str(error),
        ) from error

    except Exception as error:

        logger.exception(
            "Authentication ingestion failed"
        )

        raise HTTPException(
            status_code=500,
            detail="Authentication ingestion failed.",
        ) from error
