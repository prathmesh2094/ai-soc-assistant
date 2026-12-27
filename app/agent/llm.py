import os
import logging
import math
import time
from email.utils import parsedate_to_datetime
from groq import RateLimitError

from dotenv import load_dotenv
from langchain_groq import ChatGroq


# Load environment variables
load_dotenv()


logger = logging.getLogger(__name__)


def _retry_delay(headers, attempt):
    """Honor provider delays, including fractional seconds and HTTP dates."""
    raw = headers.get("retry-after")
    if raw is None:
        raw = headers.get("retry-after-ms")
        if raw is None:
            return 2 ** attempt + 1
        seconds = float(raw) / 1000
    else:
        try:
            seconds = float(raw)
        except ValueError:
            seconds = parsedate_to_datetime(raw).timestamp() - time.time()
    if not math.isfinite(seconds):
        raise ValueError("Invalid rate-limit delay")
    return max(0, seconds) + 1


def invoke_llm(llm, messages):
    """Limit retries to this request. Never repeat earlier graph nodes."""
    remaining = 60.0
    for attempt in range(4):
        try:
            return llm.invoke(messages)
        except RateLimitError as exc:
            if attempt == 3:
                raise
            try:
                delay = _retry_delay(exc.response.headers, attempt)
            except (TypeError, ValueError, OverflowError):
                raise exc from None
            if delay > remaining:
                raise
            remaining -= delay
            logger.warning("Groq request rate limited. Retry %d/3 in %.2fs",
                           attempt + 1, delay)
            time.sleep(delay)


def get_llm(
    model: str | None = None,
    temperature: float = 0.0,
    timeout: float = 30.0,
    max_retries: int = 2,
    max_tokens: int | None = None,
    reasoning_effort: str | None = None,
) -> ChatGroq:
    """Create a centrally configured Groq language model."""

    api_key = os.getenv("GROQ_API_KEY")

    if not api_key:
        raise ValueError("GROQ_API_KEY is not configured")

    selected_model = model or os.getenv(
        "GROQ_MODEL",
        "openai/gpt-oss-20b",
    )

    config = {
        "model": selected_model,
        "api_key": api_key,
        "temperature": temperature,
        "timeout": timeout,
        "max_retries": max_retries,
    }

    # Optional completion token budget
    if max_tokens is not None:
        config["max_tokens"] = max_tokens

    # Optional reasoning effort
    if reasoning_effort is not None:
        config["reasoning_effort"] = reasoning_effort

    return ChatGroq(**config)
