import re
from dataclasses import dataclass
from app.rag.embeddings import get_embedding_model
from app.schemas.rag import RAGDocument , RAGChunk

# ============================================================
# 1. CHUNKING CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class ChunkingConfig:
    """
    Centralized configuration for token-aware chunking.

    frozen=True prevents accidental configuration changes.
    """

    # Maximum sequence length supported by the model.
    max_sequence_length: int

    # Number of special tokens added by the tokenizer.
    special_tokens: int

    # Reserved tokens for document title and headings.
    context_budget: int = 34

    # Target overlap between consecutive chunks.
    overlap_tokens: int = 30

    @property
    def available_tokens(self) -> int:
        """
        Maximum tokens available after reserving
        space for special tokens.
        """

        return (
            self.max_sequence_length
            - self.special_tokens
        )

    @property
    def content_budget(self) -> int:
        """
        Maximum target content size before
        adding contextual information.
        """

        return (
            self.available_tokens
            - self.context_budget
        )

    def __post_init__(self):
        """
        Validate configuration immediately
        after object creation.
        """

        if self.max_sequence_length <= 0:
            raise ValueError(
                "Maximum sequence length must be positive."
            )

        if self.special_tokens < 0:
            raise ValueError(
                "Special tokens cannot be negative."
            )

        if self.context_budget < 0:
            raise ValueError(
                "Context budget cannot be negative."
            )

        if self.content_budget <= 0:
            raise ValueError(
                "Insufficient content token budget."
            )

        if not 0 <= self.overlap_tokens < self.content_budget:
            raise ValueError(
                "Overlap must be non-negative and smaller "
                "than the content budget."
            )


# ============================================================
# 2. LOAD MODEL-SPECIFIC CONFIGURATION
# ============================================================

def get_chunking_config() -> ChunkingConfig:
    """
    Dynamically retrieve token limits from
    the existing embedding model.
    """

    model = get_embedding_model()

    tokenizer = model.tokenizer

    return ChunkingConfig(
        max_sequence_length=model.max_seq_length,

        special_tokens=(
            tokenizer.num_special_tokens_to_add(
                pair=False
            )
        ),
    )


# ============================================================
# 3. TOKEN COUNTING
# ============================================================

def count_tokens(text: str,include_special_tokens: bool = False,) -> int:
    """
    Count tokens using the same tokenizer
    used by our embedding model.
    """

    # Reject invalid input types.
    if not isinstance(text, str):
        raise TypeError(
            "Token counting requires a string."
        )

    # Retrieve the existing embedding model.
    model = get_embedding_model()

    tokenizer = model.tokenizer

    # Disable truncation to obtain the true token count.
    token_ids = tokenizer.encode(
        text,
        add_special_tokens=include_special_tokens,
        truncation=False,
        verbose=False,
    )

    return len(token_ids)


# ============================================================
# 4. FINAL EMBEDDING INPUT VALIDATION
# ============================================================

def validate_embedding_text(text: str,config: ChunkingConfig,) -> int:
    """
    Validate the final embedding input and
    return its actual token count.
    """

    if not isinstance(text, str) or not text.strip():
        raise ValueError(
            "Embedding text must be a non-empty string."
        )

    # Include special tokens because this represents
    # the final model input.
    token_count = count_tokens(
        text,
        include_special_tokens=True,
    )

    # Prevent silent truncation.
    if token_count > config.max_sequence_length:

        raise ValueError(
            f"Embedding input exceeds model capacity: "
            f"{token_count} > "
            f"{config.max_sequence_length}"
        )

    return token_count

# ============================================================
# 5. INTERMEDIATE DOCUMENT SECTION
# ============================================================

@dataclass(frozen=True)
class DocumentSection:
    """
    Represents a logical section extracted
    from a cleaned RAGDocument.

    A section may exceed the embedding model's
    token capacity and require further splitting.
    """

    # Original textual content of the section.
    content: str

    # Hierarchical heading information.
    # Example:
    # ("Authentication", "MFA", "Failed Login Attempts")
    section_path: tuple[str, ...]

    def __post_init__(self):
        """
        Validate section content and heading structure.
        """

        # Reject empty or invalid section content.
        if (
            not isinstance(self.content, str)
            or not self.content.strip()
        ):
            raise ValueError(
                "Section content must be a non-empty string."
            )

        # Ensure section_path is an immutable tuple.
        if not isinstance(self.section_path, tuple):
            raise TypeError(
                "Section path must be a tuple."
            )

        # Validate individual heading values.
        for heading in self.section_path:

            if (
                not isinstance(heading, str)
                or not heading.strip()
            ):
                raise ValueError(
                    "Section headings must be non-empty strings."
                )

# ============================================================
# 6. HIERARCHICAL HEADING DETECTION
# ============================================================

# Match Markdown-style headings from level 1 to 6.
# Examples:
# # Title
# ## Section
# ### Subsection

HEADING_PATTERN = re.compile(
    r"^ {0,3}(#{1,6})[ \t]+(.+?)\s*$"
)


# ============================================================
# 7. STRUCTURE-AWARE SECTION SPLITTING
# ============================================================

def split_by_headings( document: RAGDocument,) -> list[DocumentSection]:

    """
    Split Markdown and processed HTML documents
    into logical sections while preserving their
    hierarchical heading structure.
    """

    # Store extracted sections.
    sections = []

    # Maintain the active heading hierarchy.
    # Each entry contains (heading_level, heading_text).
    heading_stack = []

    # Temporarily store section content.
    current_lines = []

    def flush_section():
        """
        Save the current section before moving
        to a new heading.
        """

        content = "\n".join(current_lines).strip()

        # Avoid generating empty sections.
        if content:

            # Extract heading names from the stack.
            section_path = tuple(
                heading
                for _, heading in heading_stack
            )

            # Create an immutable section object.
            section = DocumentSection(
                content=content,
                section_path=section_path,
            )

            sections.append(section)

        # Clear the temporary content buffer.
        current_lines.clear()

    # Process the document line by line.
    for line in document.content.splitlines():

        # Check whether the current line is a heading.
        match = HEADING_PATTERN.match(line)

        if match:

            # Save previous content before
            # modifying the heading hierarchy.
            flush_section()

            # Count heading symbols to determine level.
            level = len(match.group(1))

            # Extract the actual heading text.
            heading_text = match.group(2).strip()

            # Remove headings of equal or deeper levels.
            while (
                heading_stack
                and heading_stack[-1][0] >= level
            ):
                heading_stack.pop()

            # Add the new active heading.
            heading_stack.append(
                (level, heading_text)
            )

        else:

            # Preserve ordinary document content.
            current_lines.append(line)

    # Save the final section after processing
    # all lines in the document.
    flush_section()

    # Reject documents without usable body content.
    if not sections:
        raise ValueError(
            f"No usable sections found in "
            f"{document.metadata.document_id}"
        )

    return sections

# ============================================================
# 8. PDF PAGE-AWARE SECTION SPLITTING
# ============================================================

def split_pdf_page(document: RAGDocument,) -> list[DocumentSection]:

    """
    Extract logical sections from a single PDF page.

    Preserve available paragraph boundaries.
    Oversized sections will be handled later
    by the token-aware splitting pipeline.
    """

    # Ensure that the input is a PDF document.
    if document.metadata.file_format != "pdf":

        raise ValueError(
            "Expected a PDF document."
        )

    # Page number is required for PDF citations.
    if document.metadata.page_number is None:

        raise ValueError(
            "PDF page number is missing."
        )

    # Retrieve cleaned page content.
    text = document.content.strip()

    # Reject empty pages.
    if not text:

        raise ValueError(
            "Cannot split an empty PDF page."
        )

    # Split only at blank-line boundaries.
    # Single newlines may represent wrapped text.
    paragraphs = re.split(
        r"\n\s*\n",
        text,
    )

    sections = []

    for paragraph in paragraphs:

        paragraph = paragraph.strip()

        # Ignore empty paragraphs.
        if not paragraph:
            continue

        # PDF heading hierarchy is currently unknown.
        # Avoid fabricating section headings.
        section = DocumentSection(
            content=paragraph,
            section_path=(),
        )

        sections.append(section)

    # Ensure usable sections were generated.
    if not sections:

        raise ValueError(
            f"No usable sections found in "
            f"{document.metadata.document_id}, "
            f"page {document.metadata.page_number}"
        )

    return sections

# ============================================================
# 9. UNIFIED DOCUMENT SECTION SPLITTER
# ============================================================

def split_document_into_sections(document: RAGDocument,) -> list[DocumentSection]:

    """
    Select the appropriate section-splitting
    strategy based on document format.
    """

    file_format = document.metadata.file_format

    # Markdown and processed HTML documents
    # contain Markdown-style headings.
    if file_format in {"md", "html"}:

        return split_by_headings(document)

    # PDF documents retain page-level boundaries.
    if file_format == "pdf":

        return split_pdf_page(document)

    # Prevent unsupported documents from entering
    # the chunking pipeline.
    raise ValueError(
        f"Unsupported document format: {file_format}"
    )

# ============================================================
# 10. SENTENCE BOUNDARY DETECTION
# ============================================================

# Identify potential sentence boundaries.
#
# A boundary requires:
# 1. Sentence-ending punctuation.
# 2. One or more whitespace characters.
# 3. A likely beginning of another sentence.
#
# This avoids splitting inside identifiers such as:
# T1110.003 and 3.1.1.2.

SENTENCE_BOUNDARY_PATTERN = re.compile(
    r'(?<=[.!?])\s+(?=[A-Z0-9"“(])'
)


# Common abbreviations that should generally
# remain attached to the following text.

ABBREVIATIONS = {
    "e.g.",
    "i.e.",
    "etc.",
    "mr.",
    "mrs.",
    "dr.",
    "prof.",
    "sec.",
    "fig.",
    "no.",
    "vs.",
    "u.s.",
}


# ============================================================
# 11. SENTENCE EXTRACTION
# ============================================================

def split_into_sentences(text: str,) -> list[str]:
    """
    Split textual content at likely sentence
    boundaries while preserving technical identifiers.

    Uses deterministic rules without requiring
    additional NLP libraries or LLM calls.
    """

    # Validate the input.
    if not isinstance(text, str):
        raise TypeError(
            "Expected text to be a string."
        )

    if not text.strip():
        raise ValueError(
            "Cannot split empty text."
        )

    text = text.strip()

    # Store extracted sentences.
    sentences = []

    # Track the beginning of the current sentence.
    start = 0

    # Identify potential sentence boundaries.
    for match in SENTENCE_BOUNDARY_PATTERN.finditer(text):

        # Retrieve the candidate sentence.
        candidate = text[start:match.start()].strip()

        if not candidate:
            continue

        # Retrieve the final word.
        last_word = candidate.split()[-1].casefold()

        # Avoid splitting immediately after
        # recognized abbreviations.
        if last_word in ABBREVIATIONS:
            continue

        # Avoid separating numbered list markers
        # or standalone section identifiers
        # from their associated text.
        if re.fullmatch(
            r"\d+(?:\.\d+)*\.",
            last_word,
        ):
            continue

        # Save the completed sentence.
        sentences.append(candidate)

        # Move to the next sentence.
        start = match.end()

    # Preserve remaining content after
    # the final detected boundary.
    remaining = text[start:].strip()

    if remaining:
        sentences.append(remaining)

    # Ensure no usable content was lost.
    if not sentences:
        raise ValueError(
            "No usable sentences extracted."
        )

    return sentences

# ============================================================
# 12. OVERSIZED SENTENCE FALLBACK
# ============================================================

def split_oversized_text( text: str,budget: int,) -> list[str]:
    """
    Split oversized text while preserving original
    characters and preferring word boundaries.
    """

    if budget <= 0:
        raise ValueError("Token budget must be positive.")

    pieces = []

    remaining = text.strip()

    while count_tokens(remaining) > budget:

        # Find a fitting prefix using binary search.
        low = 1
        high = len(remaining)
        best = 0

        while low <= high:

            mid = (low + high) // 2

            if count_tokens(remaining[:mid]) <= budget:
                best = mid
                low = mid + 1

            else:
                high = mid - 1

        if best == 0:
            raise ValueError(
                "Unable to split within token budget."
            )

        # Prefer splitting at the last whitespace.
        boundary = max(
            remaining.rfind(" ", 0, best + 1),
            remaining.rfind("\n", 0, best + 1),
        )

        if boundary > 0:
            if count_tokens(remaining[:boundary]) <= budget:
                best = boundary

        pieces.append(remaining[:best].strip())

        remaining = remaining[best:].strip()

    if remaining:
        pieces.append(remaining)

    return pieces


# ============================================================
# 13. TOKEN-AWARE SECTION SPLITTING
# ============================================================

def split_section_content( section: DocumentSection,config: ChunkingConfig,) -> list[str]:
    """
    Split a logical section into token-bounded
    chunks with controlled sentence overlap.
    """

    budget = config.content_budget
    overlap = config.overlap_tokens

    # Preserve sections already within budget.
    if count_tokens(section.content) <= budget:
        return [section.content]

    # Extract sentences from oversized sections.
    sentences = split_into_sentences(section.content)

    units = []

    # Handle individually oversized sentences.
    for sentence in sentences:

        if count_tokens(sentence) > budget:

            units.extend(
                split_oversized_text(sentence, budget)
            )

        else:
            units.append(sentence)

    chunks = []
    current = []

    # Greedily group consecutive units.
    for unit in units:

        candidate = "\n".join(current + [unit])

        if count_tokens(candidate) <= budget:

            current.append(unit)
            continue

        # Save the completed chunk.
        if current:
            chunks.append("\n".join(current))

        # Preserve a small amount of previous context.
        overlap_units = []

        for previous in reversed(current):

            candidate_overlap = [
                previous,
                *overlap_units,
            ]

            overlap_text = "\n".join(candidate_overlap)

            combined = "\n".join(
                candidate_overlap + [unit]
            )

            # Respect overlap and content limits.
            if (
                count_tokens(overlap_text) > overlap
                or count_tokens(combined) > budget
            ):
                break

            overlap_units = candidate_overlap

        # Begin the next chunk.
        current = overlap_units + [unit]

    # Preserve the final chunk.
    if current:
        chunks.append("\n".join(current))

    # Validate the generated chunks.
    for chunk in chunks:

        if not chunk.strip():
            raise ValueError("Empty chunk generated.")

        if count_tokens(chunk) > budget:
            raise ValueError("Chunk exceeds token budget.")

    return chunks

# ============================================================
# 14. CONTEXT ENRICHMENT
# ============================================================

def build_embedding_text( content: str,  title: str, section_path: tuple[str, ...], config: ChunkingConfig,) -> str:
    """
    Add document and section context before embedding.
    Preserve the original chunk content separately.
    """

    # Avoid repeating the document title.
    headings = [
        heading
        for heading in section_path
        if heading.casefold() != title.casefold()
    ]

    # Prefer complete hierarchy when it fits.
    candidates = [
        " > ".join([title, *headings]),
    ]

    # Fall back to the most specific heading.
    if headings:
        candidates.append(
            f"{title} > {headings[-1]}"
        )

        candidates.append(headings[-1])

    candidates.append(title)

    # Select a context that fits both budgets.
    for context in candidates:

        if count_tokens(context) > config.context_budget:
            continue

        embedding_text = f"{context}\n\n{content}"

        if (
            count_tokens(
                embedding_text,
                include_special_tokens=True,
            )
            <= config.max_sequence_length
        ):
            return embedding_text

    # Preserve content if no context fits.
    return content

# ============================================================
# 15. STABLE CHUNK IDENTIFICATION
# ============================================================

def generate_chunk_id(   document: RAGDocument, chunk_index: int,) -> str:
    """
    Generate a deterministic chunk identifier.
    """

    document_id = document.metadata.document_id
    page_number = document.metadata.page_number

    # PDF chunks include physical page numbers.
    if page_number is not None:

        return (
            f"{document_id}"
            f"_p{page_number:04d}"
            f"_c{chunk_index:04d}"
        )

    # Markdown and HTML chunks.
    return f"{document_id}_c{chunk_index:04d}"

# ============================================================
# 16. STRUCTURED CHUNK CREATION
# ============================================================

def chunk_document( document: RAGDocument, config: ChunkingConfig,) -> list[RAGChunk]:

    """
    Convert a cleaned document into validated
    and context-enriched retrieval chunks.
    """

    # Extract logical document sections.
    sections = split_document_into_sections(
        document
    )

    chunks = []

    for section in sections:

        # Apply token-aware splitting.
        contents = split_section_content(
            section,
            config,
        )

        for content in contents:

            # Assign a sequential record-level index.
            chunk_index = len(chunks)

            # Generate a reproducible identifier.
            chunk_id = generate_chunk_id(
                document,
                chunk_index,
            )

            # Add contextual information.
            embedding_text = build_embedding_text(
                content=content,
                title=document.metadata.title,
                section_path=section.section_path,
                config=config,
            )

            # Validate final model input capacity.
            token_count = validate_embedding_text(
                embedding_text,
                config,
            )

            # Create the structured retrieval unit.
            chunk = RAGChunk(
                chunk_id=chunk_id,
                content=content,
                embedding_text=embedding_text,
                metadata=document.metadata.model_copy(
                    deep=True
                ),
                section_path=list(section.section_path),
                chunk_index=chunk_index,
                token_count=token_count,
            )

            chunks.append(chunk)

    return chunks

# ============================================================
# 17. UNIFIED CHUNKING PIPELINE
# ============================================================

def chunk_documents( documents: list[RAGDocument],) -> list[RAGChunk]:

    """
    Convert cleaned documents into validated
    retrieval-ready chunks.
    """

    if not documents:
        raise ValueError(
            "No documents provided for chunking."
        )

    # Load configuration once for the entire batch.
    config = get_chunking_config()

    all_chunks = []
    seen_ids = set()

    for document in documents:

        chunks = chunk_document(
            document,
            config,
        )

        for chunk in chunks:

            # Prevent duplicate retrieval records.
            if chunk.chunk_id in seen_ids:
                raise ValueError(
                    f"Duplicate chunk ID: {chunk.chunk_id}"
                )

            seen_ids.add(chunk.chunk_id)

            all_chunks.append(chunk)

    return all_chunks