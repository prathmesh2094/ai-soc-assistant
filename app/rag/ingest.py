import json
from pathlib import Path

import chromadb

from app.rag.loaders import load_all_documents
from app.rag.cleaning import clean_documents
from app.rag.chunking import chunk_documents
from app.rag.embeddings import generate_embeddings
from app.schemas.rag import RAGChunk


# ============================================================
# 1. CHROMADB CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

CHROMA_DIR = BASE_DIR / "chroma_db"

COLLECTION_NAME = "soc_playbooks"


# ============================================================
# 2. METADATA SERIALIZATION
# ============================================================

def serialize_metadata(chunk: RAGChunk) -> dict:
    """
    Convert structured chunk metadata into
    ChromaDB-compatible metadata.
    """

    # Convert Pydantic metadata into a dictionary.
    # Exclude unavailable optional values.
    metadata = chunk.metadata.model_dump(
        mode="json",
        exclude_none=True,
    )

    # Serialize list-based metadata.
    metadata["mitre_techniques"] = json.dumps(
        chunk.metadata.mitre_techniques,
        ensure_ascii=False,
    )

    metadata["section_path"] = json.dumps(
        chunk.section_path,
        ensure_ascii=False,
    )

    # Add chunk-specific information.
    metadata["chunk_id"] = chunk.chunk_id
    metadata["chunk_index"] = chunk.chunk_index
    metadata["token_count"] = chunk.token_count

    return metadata


# ============================================================
# 3. KNOWLEDGE BASE INGESTION
# ============================================================

def ingest_documents():
    """
    Load, clean, chunk, embed and index the
    complete SOC knowledge base.
    """

    # --------------------------------------------------------
    # STEP 1: LOAD DOCUMENTS
    # --------------------------------------------------------

    print("Loading documents...")

    documents = load_all_documents()

    print("Loaded records:", len(documents))

    # --------------------------------------------------------
    # STEP 2: CLEAN DOCUMENTS
    # --------------------------------------------------------

    print("\nCleaning documents...")

    cleaned_documents = clean_documents(documents)

    print("Cleaned records:", len(cleaned_documents))

    # --------------------------------------------------------
    # STEP 3: GENERATE STRUCTURED CHUNKS
    # --------------------------------------------------------

    print("\nGenerating chunks...")

    chunks = chunk_documents(cleaned_documents)

    if not chunks:
        raise ValueError(
            "No chunks generated."
        )

    print("Generated chunks:", len(chunks))

    # --------------------------------------------------------
    # STEP 4: PREPARE DATABASE RECORDS
    # --------------------------------------------------------

    ids = [
        chunk.chunk_id
        for chunk in chunks
    ]

    # Store original content for retrieval.
    contents = [
        chunk.content
        for chunk in chunks
    ]

    # Use enriched text for embedding.
    embedding_texts = [
        chunk.embedding_text
        for chunk in chunks
    ]

    metadatas = [
        serialize_metadata(chunk)
        for chunk in chunks
    ]

    # Prevent duplicate IDs.
    if len(ids) != len(set(ids)):
        raise ValueError(
            "Duplicate chunk IDs detected."
        )

    # --------------------------------------------------------
    # STEP 5: GENERATE EMBEDDINGS
    # --------------------------------------------------------

    print("\nGenerating embeddings...")

    embeddings = generate_embeddings(
        embedding_texts,
        show_progress=True,
    )

    print("Embedding shape:", embeddings.shape)

    # Ensure all records have corresponding embeddings.
    if embeddings.shape[0] != len(chunks):
        raise ValueError(
            "Embedding count mismatch."
        )

    # --------------------------------------------------------
    # STEP 6: CONNECT TO CHROMADB
    # --------------------------------------------------------

    client = chromadb.PersistentClient(
        path=str(CHROMA_DIR)
    )

    collection = client.get_or_create_collection(
        name=COLLECTION_NAME
    )

    # Retrieve existing IDs before updating.
    existing_ids = set(
        collection.get(include=[])["ids"]
    )

    print("\nExisting records:", len(existing_ids))

    # --------------------------------------------------------
    # STEP 7: INSERT OR UPDATE NEW RECORDS
    # --------------------------------------------------------

    print("Indexing new knowledge base...")

    collection.upsert(
        ids=ids,
        documents=contents,
        embeddings=embeddings.tolist(),
        metadatas=metadatas,
    )

    # --------------------------------------------------------
    # STEP 8: VERIFY NEW RECORDS BEFORE DELETION
    # --------------------------------------------------------

    indexed = collection.get(
        ids=ids,
        include=["documents"],
    )

    indexed_ids = indexed["ids"]

    if set(indexed_ids) != set(ids):
        raise RuntimeError(
            "Some new records were not indexed."
        )

    # Verify stored content by ID.
    expected_content = dict(zip(ids, contents))

    for record_id, content in zip(
        indexed_ids,
        indexed["documents"],
    ):
        if content != expected_content[record_id]:
            raise RuntimeError(
                f"Content mismatch: {record_id}"
            )

    print("New records verified:", len(indexed_ids))

    # --------------------------------------------------------
    # STEP 9: REMOVE PREVIOUS PROTOTYPE RECORDS
    # --------------------------------------------------------

    # Only remove obsolete records belonging
    # to the original four prototype playbooks.
    legacy_prefixes = (
        "brute_force.md_chunk_",
        "malware.md_chunk_",
        "port_scan.md_chunk_",
        "sql_injection.md_chunk_",
    )

    obsolete_ids = [
        record_id
        for record_id in existing_ids - set(ids)
        if record_id.startswith(legacy_prefixes)
    ]

    if obsolete_ids:

        collection.delete(
            ids=obsolete_ids
        )

        print(
            "Removed legacy records:",
            len(obsolete_ids),
        )

    # --------------------------------------------------------
    # STEP 10: FINAL INDEX VERIFICATION
    # --------------------------------------------------------

    final_ids = set(
        collection.get(include=[])["ids"]
    )

    if final_ids != set(ids):
        raise RuntimeError(
            "Unexpected records remain in the collection. "
            "Review before removing any additional data."
        )

    print("\n--- INGESTION SUMMARY ---")

    print("Collection:", COLLECTION_NAME)
    print("Indexed records:", collection.count())
    print("Embedding dimensions:", embeddings.shape[1])
    print("Database path:", CHROMA_DIR)

    print("\nKnowledge base ingestion completed.")


# ============================================================
# 4. SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":
    ingest_documents()