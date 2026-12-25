def precision_at_k(
    retrieved_ids: list[str],
    relevant_ids: set[str],
    k: int = 5,
) -> float:
    """Calculate the proportion of relevant results in the top K."""

    if k <= 0:
        raise ValueError("K must be positive.")

    # Select the first K retrieved chunks
    top_k = retrieved_ids[:k]

    # Count unique relevant chunks retrieved
    hits = len(set(top_k) & relevant_ids)

    return hits / k


def recall_at_k(
    retrieved_ids: list[str],
    relevant_ids: set[str],
    k: int = 5,
) -> float | None:
    """Calculate the proportion of known relevant chunks retrieved."""

    if k <= 0:
        raise ValueError("K must be positive.")

    # Recall is undefined without known relevant chunks
    if not relevant_ids:
        return None

    top_k = retrieved_ids[:k]

    hits = len(set(top_k) & relevant_ids)

    return hits / len(relevant_ids)


def reciprocal_rank_at_k(
    retrieved_ids: list[str],
    relevant_ids: set[str],
    k: int = 5,
) -> float:
    """Calculate the reciprocal rank of the first relevant chunk."""

    if k <= 0:
        raise ValueError("K must be positive.")

    # Ranking starts from 1
    for rank, chunk_id in enumerate(
        retrieved_ids[:k],
        start=1,
    ):

        if chunk_id in relevant_ids:
            return 1.0 / rank

    # No relevant result found
    return 0.0


def mean_reciprocal_rank(
    reciprocal_ranks: list[float],
) -> float:
    """Calculate average reciprocal rank across queries."""

    if not reciprocal_ranks:
        raise ValueError("Reciprocal rank list cannot be empty.")

    return sum(reciprocal_ranks) / len(reciprocal_ranks)