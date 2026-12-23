from collections import Counter

import pytest

from app.rag.loaders import load_all_documents

from app.rag.cleaning import (
    clean_documents,
    CISA_BOILERPLATE,
)


# ============================================================
# 1. LOAD AND CLEAN DOCUMENTS ONCE
# ============================================================

@pytest.fixture(scope="module")
def rag_documents():
    """
    Load and clean the knowledge base once
    for all tests in this module.
    """

    original = load_all_documents()

    # Preserve an independent snapshot before cleaning.
    snapshot = [
        doc.model_copy(deep=True)
        for doc in original
    ]

    cleaned = clean_documents(original)

    return original, snapshot, cleaned


# ============================================================
# 2. DOCUMENT COUNT VALIDATION
# ============================================================

def test_document_counts(rag_documents):

    original, _, cleaned = rag_documents

    assert len(original) == 200
    assert len(cleaned) == len(original)

    unique_ids = {
        doc.metadata.document_id
        for doc in cleaned
    }

    assert len(unique_ids) == 21


# ============================================================
# 3. DOCUMENT FORMAT DISTRIBUTION
# ============================================================

def test_document_distribution(rag_documents):

    _, _, cleaned = rag_documents

    distribution = Counter(
        doc.metadata.file_format
        for doc in cleaned
    )

    assert distribution == {
        "pdf": 183,
        "html": 9,
        "md": 8,
    }


# ============================================================
# 4. ORIGINAL DATA PROTECTION
# ============================================================

def test_original_data_preserved(rag_documents):

    original, snapshot, _ = rag_documents

    # Ensure cleaning has not modified original data.
    assert original == snapshot


# ============================================================
# 5. METADATA PRESERVATION
# ============================================================

def test_metadata_preserved(rag_documents):

    original, _, cleaned = rag_documents

    for before, after in zip(original, cleaned):

        assert before.metadata == after.metadata

        assert before is not after

        assert before.metadata is not after.metadata

        assert (
            before.metadata.mitre_techniques
            is not after.metadata.mitre_techniques
        )


# ============================================================
# 6. EMPTY CONTENT DETECTION
# ============================================================

def test_non_empty_content(rag_documents):

    _, _, cleaned = rag_documents

    assert all(
        doc.content.strip()
        for doc in cleaned
    )


# ============================================================
# 7. IDEMPOTENCY
# ============================================================

def test_cleaning_idempotency(rag_documents):

    _, _, cleaned = rag_documents

    second_pass = clean_documents(cleaned)

    assert cleaned == second_pass


# ============================================================
# 8. CISA BOILERPLATE REMOVAL
# ============================================================

def test_cisa_boilerplate_removed(rag_documents):

    _, _, cleaned = rag_documents

    cisa_docs = [
        doc for doc in cleaned
        if doc.metadata.organization == "CISA"
    ]

    assert len(cisa_docs) == 6

    for doc in cisa_docs:

        for line in doc.content.splitlines():

            assert (
                line.strip().casefold()
                not in CISA_BOILERPLATE
            )


# ============================================================
# 9. MITRE IDENTIFIER PRESERVATION
# ============================================================

def test_mitre_identifiers(rag_documents):

    _, _, cleaned = rag_documents

    mitre_docs = [
        doc for doc in cleaned
        if doc.metadata.organization == "MITRE"
    ]

    assert len(mitre_docs) == 5

    for doc in mitre_docs:

        assert doc.metadata.mitre_techniques

        for technique in doc.metadata.mitre_techniques:

            assert technique in doc.content


# ============================================================
# 10. NIST SEMANTIC PRESERVATION
# ============================================================

def test_nist_semantic_preservation(rag_documents):

    _, _, cleaned = rag_documents

    document = next(
        doc for doc in cleaned
        if (
            doc.metadata.document_id
            == "nist_sp_800_63b_4"
            and doc.metadata.page_number == 25
        )
    )

    # Verify that an important negative
    # statement remains unchanged.
    assert (
        "Passwords are not phishing-resistant."
        in document.content
    )


# ============================================================
# 11. MARKDOWN STRUCTURE PRESERVATION
# ============================================================

def test_markdown_structure(rag_documents):

    _, _, cleaned = rag_documents

    playbooks = [
        doc for doc in cleaned
        if doc.metadata.document_type == "playbook"
    ]

    assert len(playbooks) == 8

    for doc in playbooks:

        assert "## Description" in doc.content
        assert "## Investigation Steps" in doc.content
        assert "## Evidence Limitations" in doc.content
        assert "## References" in doc.content


# ============================================================
# 12. RECORD UNIQUENESS
# ============================================================

def test_unique_records(rag_documents):

    _, _, cleaned = rag_documents

    record_keys = {
        (
            doc.metadata.document_id,
            doc.metadata.page_number,
        )
        for doc in cleaned
    }

    assert len(record_keys) == len(cleaned)