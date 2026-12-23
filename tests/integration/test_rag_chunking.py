import pytest

from app.rag.loaders import load_all_documents
from app.rag.cleaning import clean_documents

from app.rag.chunking import (
    chunk_documents,
    count_tokens,
    get_chunking_config,
)


@pytest.fixture(scope="module")
def pipeline():

    documents = clean_documents(
        load_all_documents()
    )

    chunks = chunk_documents(documents)

    return documents, chunks


# Verify that every source record produced chunks.
def test_source_coverage(pipeline):

    documents, chunks = pipeline

    original = {
        (
            d.metadata.document_id,
            d.metadata.page_number,
        )
        for d in documents
    }

    generated = {
        (
            c.metadata.document_id,
            c.metadata.page_number,
        )
        for c in chunks
    }

    assert original == generated


# Verify unique chunk identifiers.
def test_unique_chunk_ids(pipeline):

    _, chunks = pipeline

    assert len(chunks) == 921

    assert len({
        c.chunk_id for c in chunks
    }) == len(chunks)


# Independently verify actual token counts.
def test_token_limits(pipeline):

    _, chunks = pipeline

    config = get_chunking_config()

    for chunk in chunks:

        actual = count_tokens(
            chunk.embedding_text,
            include_special_tokens=True,
        )

        assert actual == chunk.token_count

        assert actual <= config.max_sequence_length

        assert count_tokens(
            chunk.content
        ) <= config.content_budget


# Verify original content is present
# inside the enriched embedding text.
def test_embedding_content(pipeline):

    _, chunks = pipeline

    for chunk in chunks:

        assert chunk.content.strip()

        assert chunk.embedding_text.strip()

        assert chunk.content in chunk.embedding_text


# Verify metadata inheritance.
def test_metadata_integrity(pipeline):

    documents, chunks = pipeline

    metadata_lookup = {
        (
            d.metadata.document_id,
            d.metadata.page_number,
        ): d.metadata
        for d in documents
    }

    for chunk in chunks:

        key = (
            chunk.metadata.document_id,
            chunk.metadata.page_number,
        )

        assert chunk.metadata == metadata_lookup[key]


# Verify reproducible results.
def test_deterministic_chunking(pipeline):

    documents, first = pipeline

    second = chunk_documents(documents)

    assert first == second


# Verify empty input rejection.
def test_empty_input():

    with pytest.raises(ValueError):
        chunk_documents([])
        