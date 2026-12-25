import csv
import random
from pathlib import Path

from evaluation.queries import EVALUATION_QUERIES

from app.rag.retrieval import (
    search_soc_knowledgebase,
    search_bm25,
    reciprocal_rank_fusion,
)


# Number of results evaluated per retrieval method
TOP_K = 5

# Larger candidate pool for hybrid retrieval
CANDIDATE_COUNT = 20

# Fixed seed makes shuffling reproducible
RANDOM_SEED = 42

# Location of the evaluation dataset
OUTPUT_PATH = Path(__file__).parent / "relevance_labels.csv"


def retrieve_candidates(query: str) -> dict:
    """
    Retrieve candidates using all three retrieval methods.
    """

    # Semantic search
    dense_results = search_soc_knowledgebase(
        query,
        n_results=CANDIDATE_COUNT,
    )

    # Keyword-based search
    bm25_results = search_bm25(
        query,
        n_results=CANDIDATE_COUNT,
    )

    # Combine existing results using RRF.
    # Avoid executing both searches again.
    hybrid_results = reciprocal_rank_fusion(
        dense_results,
        bm25_results,
    )

    return {
        "semantic": dense_results[:TOP_K],
        "bm25": bm25_results[:TOP_K],
        "hybrid": hybrid_results[:TOP_K],
    }


def pool_candidates(results: dict) -> list:
    """
    Remove duplicate chunks within a single query.
    """

    unique_chunks = {}

    for method_results in results.values():

        for chunk in method_results:

            chunk_id = chunk["chunk_id"]

            # Keep only one copy of each chunk
            unique_chunks.setdefault(chunk_id, chunk)

    return list(unique_chunks.values())


def build_evaluation_dataset() -> list:
    """
    Build query-chunk pairs for relevance annotation.
    """

    dataset = []

    query_number = 0

    # Local random generator for reproducibility
    rng = random.Random(RANDOM_SEED)

    for category, queries in EVALUATION_QUERIES.items():

        for query in queries:

            query_number += 1

            query_id = f"Q{query_number:03d}"

            print(f"Processing {query_id}: {query}")

            # Retrieve results from all three methods
            results = retrieve_candidates(query)

            # Remove duplicates for this query
            candidates = pool_candidates(results)

            # Hide original retrieval ranking
            rng.shuffle(candidates)

            print(f"Unique candidates: {len(candidates)}")

            for chunk in candidates:

                dataset.append({
                    "query_id": query_id,
                    "category": category,
                    "query": query,
                    "chunk_id": chunk["chunk_id"],
                    "title": chunk["title"],
                    "section_path": " > ".join(
                        chunk.get("section_path") or []
                    ),
                    "content": chunk["text"],

                    # Filled during relevance annotation
                    "relevant": "",
                })

    return dataset


def save_dataset(dataset: list) -> None:
    """
    Save evaluation candidates into a CSV file.
    """

    if not dataset:
        raise ValueError("Evaluation dataset is empty.")

    # Prevent accidental deletion of existing labels
    if OUTPUT_PATH.exists():
        raise FileExistsError(
            "Evaluation CSV already exists. "
            "Back it up before regenerating."
        )

    with OUTPUT_PATH.open(
        "x",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=dataset[0].keys(),
        )

        writer.writeheader()
        writer.writerows(dataset)


if __name__ == "__main__":

    dataset = build_evaluation_dataset()

    save_dataset(dataset)

    print("\n--- EVALUATION DATASET SUMMARY ---")

    print(
        "Total queries:",
        len({row["query_id"] for row in dataset}),
    )

    print("Total query-chunk pairs:", len(dataset))

    print(
        "Unique chunks:",
        len({row["chunk_id"] for row in dataset}),
    )

    print("Dataset saved at:", OUTPUT_PATH)