import json
from pathlib import Path
from functools import lru_cache
import chromadb
from app.rag.embeddings import   get_embedding_model, generate_embeddings
import re
from rank_bm25 import BM25Okapi

# Match standalone MITRE ATT&CK technique identifiers.
# Examples: T1078, T1110.003, MITRE T1110.004

MITRE_ID_PATTERN = re.compile(
    r"(?:MITRE\s+)?T\d{4}(?:\.\d{3})?",
    re.IGNORECASE,
)


def is_exact_identifier_query(query: str) -> bool:
    """
    Determine whether a query contains only
    a MITRE technique identifier.
    """

    return bool( MITRE_ID_PATTERN.fullmatch(query.strip()))
# ============================================================
# 1. DATABASE CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

CHROMA_DIR = BASE_DIR / "chroma_db"

COLLECTION_NAME = "soc_playbooks"


# ============================================================
# 2. COLLECTION INITIALIZATION
# ============================================================

@lru_cache(maxsize=1)
def get_collection():
    """
    Load and cache the existing ChromaDB collection.
    """

    client = chromadb.PersistentClient( path=str(CHROMA_DIR))

    # Retrieve the existing collection.
    # Avoid silently creating an empty collection.
    return client.get_collection(
        name=COLLECTION_NAME
    )


# ============================================================
# 3. BACKWARD COMPATIBILITY
# ============================================================

def _load():
    """
    Preserve compatibility with existing code.
    """

    return get_embedding_model(), get_collection()


# ============================================================
# 4. SEMANTIC KNOWLEDGE RETRIEVAL
# ============================================================

def search_soc_knowledgebase( query: str, n_results: int = 2,) -> list[dict]:
    """
    Retrieve relevant SOC knowledge using
    dense vector similarity search.
    """

    # Validate the search query.
    if not isinstance(query, str) or not query.strip():
        raise ValueError(
            "Search query cannot be empty."
        )

    # Validate requested result count.
    if (
        type(n_results) is not int
        or n_results <= 0
    ):
        raise ValueError(
            "n_results must be a positive integer."
        )

    collection = get_collection()

    total_records = collection.count()

    # Return an empty result for an empty index.
    if total_records == 0:
        return []

    # Use the same embedding pipeline as indexing.
    query_embedding = generate_embeddings(
        [query.strip()]
    )

    # Perform dense vector similarity search.
    results = collection.query(
        query_embeddings=query_embedding.tolist(),
        n_results=min(n_results, total_records),
        include=[
            "documents",
            "metadatas",
            "distances",
        ],
    )

    output = []

    # Reconstruct structured retrieval results.
    for index, chunk_id in enumerate(
        results["ids"][0]
    ):

        metadata = results["metadatas"][0][index]

        output.append({

            # Preserve compatibility with existing tools.
            "text": results["documents"][0][index],
            "source": metadata["source"],
            "chunk_id": chunk_id,

            # Additional citation metadata.
            "document_id": metadata["document_id"],
            "title": metadata["title"],
            "organization": metadata["organization"],
            "document_type": metadata["document_type"],
            "category": metadata["category"],

            # Optional source information.
            "page_number": metadata.get("page_number"),
            "source_url": metadata.get("source_url"),
            "version": metadata.get("version"),

            # Restore serialized lists.
            "section_path": json.loads(
                metadata.get("section_path", "[]")
            ),

            "mitre_techniques": json.loads(
                metadata.get("mitre_techniques", "[]")
            ),

            # Raw vector distance.
            "distance": results["distances"][0][index],
        })

    return output

# ============================================================
# 5. BM25 TOKENIZATION
# ============================================================

def tokenize_bm25(text: str) -> list[str]:
    """
    Tokenize text for lexical retrieval.

    Preserve technical identifiers, numbers
    and hyphenated security terminology.
    """

    if not isinstance(text, str):
        raise TypeError("Expected a string.")

    # Normalize capitalization.
    text = text.casefold()

    # Preserve identifiers such as:
    # T1110.003
    # 800-63B-4
    # phishing-resistant
    # 192.168.1.1
    tokens = re.findall(
        r"[a-z0-9]+(?:[.-][a-z0-9]+)*",
        text,
    )

    return tokens

# ============================================================
# 6. BM25 INDEX INITIALIZATION
# ============================================================

@lru_cache(maxsize=1)
def get_bm25_index():
    """
    Build and cache the BM25 index using
    existing ChromaDB records.
    """

    collection = get_collection()

    # Retrieve stored content without loading vectors.
    records = collection.get(
        include=["documents", "metadatas"]
    )

    if not records["ids"]:
        raise ValueError(
            "Cannot build BM25 from an empty collection."
        )

    corpus = []

    # Construct searchable text for every chunk.
    for text, metadata in zip(
        records["documents"],
        records["metadatas"],
    ):

        # Restore serialized metadata.
        section_path = json.loads(
            metadata.get("section_path", "[]")
        )

        techniques = json.loads(
            metadata.get("mitre_techniques", "[]")
        )

        # Include contextual information
        # and exact MITRE identifiers.
        searchable_text = " ".join([
            metadata.get("title", ""),
            " ".join(section_path),
            " ".join(techniques),
            text,
        ])

        # Convert document into lexical tokens.
        tokens = tokenize_bm25(searchable_text)

        corpus.append(tokens)

    if not any(corpus):
        raise ValueError(
            "No searchable BM25 tokens found."
        )

    # Build the keyword retrieval index.
    index = BM25Okapi(corpus)

    return index, records

# ============================================================
# 7. BM25 KEYWORD RETRIEVAL
# ============================================================

def search_bm25(
    query: str,
    n_results: int = 5,
) -> list[dict]:
    """
    Retrieve relevant knowledge using
    BM25 lexical similarity.
    """

    # Validate query.
    if not isinstance(query, str) or not query.strip():
        raise ValueError(
            "Search query cannot be empty."
        )

    if type(n_results) is not int or n_results <= 0:
        raise ValueError(
            "n_results must be a positive integer."
        )

    # Retrieve cached index and source records.
    index, records = get_bm25_index()

    # Use the same tokenizer as indexing.
    query_tokens = tokenize_bm25(query)

    if not query_tokens:
        return []

    # Calculate BM25 relevance scores.
    scores = index.get_scores(query_tokens)

    # Rank documents by descending score.
    ranked_indices = sorted(
        range(len(scores)),
        key=lambda i: (-scores[i], records["ids"][i]),
    )

    results = []

    for i in ranked_indices:

        # Exclude non-positive lexical scores.
        if scores[i] <= 0:
            continue

        metadata = records["metadatas"][i]

        results.append({

            "chunk_id": records["ids"][i],

            "text": records["documents"][i],

            "source": metadata["source"],

            "document_id": metadata["document_id"],

            "title": metadata["title"],

            "organization": metadata["organization"],

            "document_type": metadata["document_type"],

            "category": metadata["category"],

            "page_number": metadata.get("page_number"),

            "source_url": metadata.get("source_url"),

            "version": metadata.get("version"),

            "section_path": json.loads(
                metadata.get("section_path", "[]")
            ),

            "mitre_techniques": json.loads(
                metadata.get("mitre_techniques", "[]")
            ),

            "bm25_score": float(scores[i]),
        })

        # Stop after collecting enough results.
        if len(results) >= n_results:
            break

    return results

# ============================================================
# 8. RECIPROCAL RANK FUSION
# ============================================================

def reciprocal_rank_fusion( dense_results: list[dict], sparse_results: list[dict], k: int = 60,) -> list[dict]:

    """
    Combine dense and BM25 retrieval results using Reciprocal Rank Fusion.
    Merge duplicate chunks using their unique IDs.
    """

    # Validate the smoothing constant.
    if type(k) is not int or k <= 0:
        raise ValueError(
            "RRF constant must be a positive integer."
        )

    # Store unique chunks and their combined scores.
    fused_results = {}

    # Process both retrieval systems.
    retrieval_systems = [
        ("dense", dense_results),
        ("bm25", sparse_results),
    ]

    for method, results in retrieval_systems:

        # Prevent duplicate contributions from
        # the same retrieval system.
        seen_ids = set()

        # Ranking positions start from 1.
        for rank, result in enumerate(
            results,
            start=1,
        ):

            chunk_id = result["chunk_id"]

            if chunk_id in seen_ids:
                continue

            seen_ids.add(chunk_id)

            # Initialize a new fused result.
            if chunk_id not in fused_results:

                fused_results[chunk_id] = {
                    **result,
                    "rrf_score": 0.0,
                    "dense_rank": None,
                    "bm25_rank": None,
                    "distance": None,
                    "bm25_score": None,
                }

            record = fused_results[chunk_id]

            # Calculate reciprocal rank contribution.
            record["rrf_score"] += 1 / (k + rank)

            # Preserve original retrieval information.
            if method == "dense":

                record["dense_rank"] = rank

                record["distance"] = result.get(
                    "distance"
                )

            else:

                record["bm25_rank"] = rank

                record["bm25_score"] = result.get(
                    "bm25_score"
                )

    # Sort by descending RRF score.
    # Use chunk ID for deterministic tie-breaking.
    ranked_results = sorted(
        fused_results.values(),
        key=lambda item: (
            -item["rrf_score"],
            item["chunk_id"],
        ),
    )

    return ranked_results

# ============================================================
# 9. HYBRID KNOWLEDGE RETRIEVAL
# ============================================================

def hybrid_search(   query: str, n_results: int = 5, candidate_count: int = 20,) -> list[dict]:

    """
    Combine semantic and lexical retrieval to return ranked SOC knowledge.
    """

    # Validate the search query.
    if not isinstance(query, str) or not query.strip():
        raise ValueError(
            "Search query cannot be empty."
        )

    if type(n_results) is not int or n_results <= 0:
        raise ValueError(
            "n_results must be a positive integer."
        )

    if (
        type(candidate_count) is not int
        or candidate_count < n_results
    ):
        raise ValueError(
            "Candidate count must be at least n_results."
        )

    # Retrieve semantic candidates.
    dense_results = search_soc_knowledgebase(
        query=query,
        n_results=candidate_count,
    )

    # Retrieve keyword-based candidates.
    sparse_results = search_bm25(
        query=query,
        n_results=candidate_count,
    )

    # Combine both ranked result lists.
    fused_results = reciprocal_rank_fusion(
        dense_results=dense_results,
        sparse_results=sparse_results,
    )

    # Return the highest-ranked unique chunks.
    return fused_results[:n_results]


def adaptive_search( query: str, n_results: int = 5,) -> list[dict]:
    """
    Select the retrieval method based on query type.

    Standalone MITRE identifiers use BM25.
    Natural language queries use hybrid retrieval.
    """

    # Reject invalid queries
    if not isinstance(query, str) or not query.strip():
        raise ValueError("Query must be a non-empty string.")

    if n_results <= 0:
        raise ValueError("n_results must be positive.")

    query = query.strip()

    # Use keyword search for exact identifiers
    if is_exact_identifier_query(query):
        return search_bm25(
            query,
            n_results=n_results,
        )

    # Use hybrid retrieval for all other queries
    return hybrid_search(
        query,
        n_results=n_results,
    )