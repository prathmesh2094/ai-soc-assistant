from functools import lru_cache
import numpy as np
from sentence_transformers import SentenceTransformer


# ============================================================
# 1. EMBEDDING MODEL CONFIGURATION
# ============================================================

# Single source of truth for the embedding model.
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"

# Number of chunks processed together.
EMBEDDING_BATCH_SIZE = 32


# ============================================================
# 2. CENTRALIZED MODEL INITIALIZATION
# ============================================================

@lru_cache(maxsize=1)
def get_embedding_model() -> SentenceTransformer:
    """
    Load and cache the embedding model.

    Subsequent calls reuse the existing model
    within the same Python process.
    """

    return SentenceTransformer(
        EMBEDDING_MODEL_NAME
    )


# ============================================================
# 3. EMBEDDING GENERATION
# ============================================================

def generate_embeddings( texts: list[str],show_progress: bool = False,) -> np.ndarray:

    """
    Generate normalized embeddings for a batch
    of documents or search queries.
    """

    # Reject empty input.
    if not texts:
        raise ValueError(
            "No texts provided for embedding."
        )

    # Reject empty or invalid individual inputs.
    if not all(
        isinstance(text, str) and text.strip()
        for text in texts
    ):
        raise ValueError(
            "All embedding inputs must be non-empty strings."
        )

    model = get_embedding_model()

    # Prevent silent truncation.
    for index, text in enumerate(texts):

        token_count = len(
            model.tokenizer.encode(
                text,
                add_special_tokens=True,
                truncation=False,
                verbose=False,
            )
        )

        if token_count > model.max_seq_length:
            raise ValueError(
                f"Input {index} exceeds model capacity: "
                f"{token_count} tokens."
            )

    # Generate embeddings in batches.
    embeddings = model.encode(
        texts,
        batch_size=EMBEDDING_BATCH_SIZE,
        show_progress_bar=show_progress,
        convert_to_numpy=True,
        normalize_embeddings=True,
    )

    # Validate embedding matrix dimensions.
    expected_shape = (
        len(texts),
        model.get_embedding_dimension(),
    )

    if embeddings.shape != expected_shape:
        raise ValueError(
            f"Unexpected embedding shape: "
            f"{embeddings.shape}"
        )

    # Reject NaN and infinite values.
    if not np.isfinite(embeddings).all():
        raise ValueError(
            "Invalid numerical values in embeddings."
        )

    # Reject zero-length or incorrectly normalized vectors.
    norms = np.linalg.norm(embeddings, axis=1)

    if not np.allclose(norms, 1.0, atol=1e-5):
        raise ValueError(
            "Embedding normalization failed."
        )

    return embeddings