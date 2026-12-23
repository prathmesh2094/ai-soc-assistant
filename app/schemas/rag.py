from typing import Literal
from pydantic import BaseModel, Field, ConfigDict


# ============================================================
# 1. DOCUMENT METADATA
# ============================================================

class DocumentMetadata(BaseModel):
    """
    Stores information about the origin and identity
    of a document.
    """

    # Reject unexpected fields and remove surrounding whitespace.
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    # Stable identifier for the original document.
    document_id: str = Field(min_length=1)

    # Human-readable document title.
    title: str = Field(min_length=1)

    # Relative file path for source tracking and citations.
    source: str = Field(min_length=1)

    # Organization responsible for the document.
    organization: str = Field(min_length=1)

    # Distinguish authoritative references from
    # our custom SOC playbooks.
    document_type: Literal[
        "reference",
        "playbook",
    ]

    # Original document format.
    file_format: Literal[
        "pdf",
        "html",
        "md",
    ]

    # Security domain of the document.
    category: str = Field(min_length=1)

    # Document version, if available.
    version: str | None = None

    # Relevant MITRE ATT&CK technique identifiers.
    mitre_techniques: list[str] = Field(
        default_factory=list
    )

    # Original source URL, if available.
    source_url: str | None = None

    # One-based page number for PDF citations.
    page_number: int | None = Field(
        default=None,
        ge=1,
    )


# ============================================================
# 2. STANDARDIZED RAG DOCUMENT
# ============================================================

class RAGDocument(BaseModel):
    """
    Common output structure returned by all
    document loaders before chunking.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    # Extracted textual content.
    # Empty or whitespace-only content is rejected.
    content: str = Field(min_length=1)

    # Information describing the document.
    metadata: DocumentMetadata