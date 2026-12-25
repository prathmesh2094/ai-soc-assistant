from pathlib import Path
from time import perf_counter
import pandas as pd
import numpy as np
from app.rag.retrieval import  search_soc_knowledgebase, search_bm25, hybrid_search,   adaptive_search
from evaluation.metrics import  precision_at_k, recall_at_k, reciprocal_rank_at_k, mean_reciprocal_rank



# Directory containing evaluation files
BASE_DIR = Path(__file__).resolve().parent

DATASET_PATH = BASE_DIR / "ground_truth.csv"

TOP_K = 5


# Register retrieval methods
RETRIEVERS = {
    "Semantic": search_soc_knowledgebase,
    "BM25": search_bm25,
    "Hybrid": hybrid_search,
    "Adaptive": adaptive_search,
}


def load_ground_truth() -> pd.DataFrame:
    """Load and validate the labelled evaluation dataset."""

    df = pd.read_csv(DATASET_PATH)

    if df.empty:
        raise ValueError("Evaluation dataset is empty.")

    # Reject missing or invalid relevance labels
    if not df["relevant"].isin([0, 1]).all():
        raise ValueError("Invalid or missing relevance labels.")

    # Each query-chunk pair must be unique
    if df.duplicated(["query_id", "chunk_id"]).any():
        raise ValueError("Duplicate query-chunk pairs found.")

    return df


def warm_up_retrievers():
    """Initialize retrieval models and indexes before benchmarking."""

    query = "Repeated authentication failures"

    print("\nWarming up retrieval methods...")

    for name, retriever in RETRIEVERS.items():

        retriever(query, n_results=TOP_K)

        print(f"{name} ready")


def benchmark_retrievers(df: pd.DataFrame) -> pd.DataFrame:
    """Evaluate every retrieval method against every query."""

    records = []

    # Group candidate chunks by their original query
    for query_id, group in df.groupby("query_id"):

        query = group["query"].iloc[0]
        category = group["category"].iloc[0]

        # Retrieve all manually or provisionally labelled relevant IDs
        relevant_ids = set(
            group.loc[group["relevant"] == 1, "chunk_id"]
        )

        # All candidates that have relevance judgments
        judged_ids = set(group["chunk_id"])

        print(f"\nProcessing {query_id}: {query}")

        for method, retriever in RETRIEVERS.items():

            # Start measuring retrieval time
            start = perf_counter()

            results = retriever(
                query,
                n_results=TOP_K,
            )

            # Convert elapsed seconds into milliseconds
            latency_ms = (perf_counter() - start) * 1000

            # Preserve retrieval ranking
            retrieved_ids = [
                result["chunk_id"]
                for result in results
            ]

            # Prevent unlabelled results from being
            # incorrectly treated as irrelevant
            unjudged = set(retrieved_ids) - judged_ids

            if unjudged:
                raise ValueError(
                    f"Unjudged chunks for {query_id}: {unjudged}"
                )

            # Calculate retrieval metrics
            precision = precision_at_k(
                retrieved_ids, relevant_ids, TOP_K
            )

            recall = recall_at_k(
                retrieved_ids, relevant_ids, TOP_K
            )

            rr = reciprocal_rank_at_k(
                retrieved_ids, relevant_ids, TOP_K
            )

            # Store individual query results
            records.append({
                "query_id": query_id,
                "category": category,
                "query": query,
                "method": method,
                "precision_at_5": precision,
                "recall_at_5": recall,
                "reciprocal_rank_at_5": rr,
                "latency_ms": latency_ms,
                "known_relevant": len(relevant_ids),
            })

    return pd.DataFrame(records)


def generate_summary(results: pd.DataFrame) -> pd.DataFrame:
    """Calculate overall performance for each retrieval method."""

    summary = []

    for method, group in results.groupby("method"):

        summary.append({
            "method": method,

            "precision_at_5": group[
                "precision_at_5"
            ].mean(),

            # Pandas excludes undefined recall values
            "recall_at_5": group[
                "recall_at_5"
            ].mean(),

            "mrr_at_5": mean_reciprocal_rank(
                group["reciprocal_rank_at_5"].tolist()
            ),

            "avg_latency_ms": group[
                "latency_ms"
            ].mean(),

            "p95_latency_ms": np.percentile(
                group["latency_ms"], 95
            ),

            "total_queries": len(group),

            "recall_evaluable_queries": group[
                "recall_at_5"
            ].count(),
        })

    return pd.DataFrame(summary)


if __name__ == "__main__":

    # Step 1: Load ground truth
    dataset = load_ground_truth()

    print("Evaluation pairs:", len(dataset))
    print("Total queries:", dataset["query_id"].nunique())

    # Step 2: Initialize retrieval methods
    warm_up_retrievers()

    # Step 3: Run benchmark
    results = benchmark_retrievers(dataset)

    # Step 4: Generate overall comparison
    summary = generate_summary(results)

    # Step 5: Calculate category-level performance
    category_summary = results.groupby(
        ["category", "method"]
    )[
        [
            "precision_at_5",
            "recall_at_5",
            "reciprocal_rank_at_5",
            "latency_ms",
        ]
    ].mean().reset_index()

    # Step 6: Display results
    print("\n--- OVERALL PERFORMANCE ---")
    print(summary.round(4).to_string(index=False))

    print("\n--- CATEGORY PERFORMANCE ---")
    print(category_summary.round(4).to_string(index=False))

    # Step 7: Save results for future comparison
    results.to_csv(
        BASE_DIR / "benchmark_results.csv",
        index=False,
    )

    summary.to_csv(
        BASE_DIR / "benchmark_summary.csv",
        index=False,
    )

    category_summary.to_csv(
        BASE_DIR / "benchmark_categories.csv",
        index=False,
    )

    print("\nBenchmark completed successfully.")