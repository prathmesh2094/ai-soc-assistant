import re
import unicodedata

from app.schemas.rag import RAGDocument

# ============================================================
# CISA BOILERPLATE CONFIGURATION
# ============================================================

# Known standalone branding and social media lines.
# Store in lowercase for case-insensitive comparison.

CISA_BOILERPLATE = {
    "cisa | defend today, secure tomorrow",
    "@cisagov",
    "facebook.com/cisa",
    "@cisagov | @cyber | @uscert_gov",
    "cisa.gov",
    "linkedin.com/company/cisagov",
    "central@cisa.gov",
}

# ============================================================
# NIST HEADER CONFIGURATION
# ============================================================

# Document-specific recurring header sequences.
# The complete sequence must match before removal.

NIST_HEADERS = {

    "nist_sp_800_61r3": (
        "NIST SP 800-61r3",
        "Incident Response Recommendations and",
        "April 2025",
        "Considerations for Cyber Risk Management",
    ),

    "nist_sp_800_63b_4": (
        "NIST SP 800-63B-4",
        "July 2025",
        "Digital Identity Guidelines",
        "Authentication and Authenticator Management",
    ),
}


# Physical PDF page offset for Arabic page numbering.
# Derived from our document inspection.

NIST_PAGE_OFFSETS = {
    "nist_sp_800_61r3": 8,
    "nist_sp_800_63b_4": 11,
}
# ============================================================
# 1. GENERAL TEXT NORMALIZATION
# ============================================================

def normalize_text(text: str) -> str:
    """
    Normalize extracted document text while
    preserving its semantic meaning and structure.
    """

    # Ensure the input is textual data.
    if not isinstance(text, str):
        raise TypeError(
            "Expected text to be a string."
        )

    # Reject empty input.
    if not text.strip():
        raise ValueError(
            "Cannot normalize empty text."
        )

    # Normalize equivalent Unicode representations.
    # NFC preserves compatibility distinctions.
    text = unicodedata.normalize("NFC", text)

    # Standardize Windows and Unix line endings.
    text = text.replace("\r\n", "\n")
    text = text.replace("\r", "\n")

    # Replace non-breaking spaces with normal spaces.
    text = text.replace("\u00a0", " ")

    # Remove zero-width spaces.
    text = text.replace("\u200b", "")

    # Remove byte order marks.
    text = text.replace("\ufeff", "")

    # Remove unnecessary control characters.
    # Preserve tabs and newline characters.
    text = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]",
        "",
        text,
    )

    # Remove whitespace-only lines while
    # preserving their paragraph boundaries.
    text = re.sub(
        r"^[ \t]+$",
        "",
        text,
        flags=re.MULTILINE,
    )

    # Reduce excessive blank lines.
    text = re.sub(
        r"\n{3,}",
        "\n\n",
        text,
    )

    # Remove leading and trailing blank lines.
    text = text.strip("\n")

    # Ensure normalization has not produced
    # an empty document.
    if not text.strip():
        raise ValueError(
            "Text is empty after normalization."
        )

    return text

# ============================================================
# 2. CISA DOCUMENT CLEANING
# ============================================================

def clean_cisa_text(text: str) -> str:
    """
    Remove known CISA branding and social media
    boilerplate while preserving meaningful content.
    """

    # Apply general normalization.
    text = normalize_text(text)

    # Store meaningful lines.
    cleaned_lines = []

    # Process each line separately.
    for line in text.splitlines():

        # Normalize only for comparison.
        # Preserve the original line in the output.
        comparison_line = line.strip().casefold()

        # Skip identified boilerplate.
        if comparison_line in CISA_BOILERPLATE:
            continue

        # Preserve meaningful content.
        cleaned_lines.append(line)

    # Reconstruct the document.
    cleaned_text = "\n".join(cleaned_lines)

    # Remove excessive blank lines introduced
    # by boilerplate removal.
    return normalize_text(cleaned_text)

# ============================================================
# 3. NIST DOCUMENT CLEANING
# ============================================================

def clean_nist_text(
    text: str,
    document_id: str,
    page_number: int,
) -> str:

    """
    Remove confirmed recurring NIST headers and
    printed page numbers while preserving document
    content and technical information.
    """

    # Apply general normalization.
    text = normalize_text(text)

    # Validate physical page number.
    if page_number < 1:
        raise ValueError(
            "Page number must be positive."
        )

    # Preserve cover pages.
    if page_number <= 2:
        return text

    # Retrieve the expected header.
    expected_header = NIST_HEADERS.get(document_id)

    # Preserve documents with unknown layouts.
    if expected_header is None:
        return text

    # Split text into individual lines.
    lines = text.splitlines()

    # Identify non-empty lines while preserving
    # their original positions.
    non_empty_indices = [
        index
        for index, line in enumerate(lines)
        if line.strip()
    ]

    # Avoid processing incomplete pages.
    if len(non_empty_indices) < 5:
        return text

    # Extract the first four non-empty lines.
    actual_header = tuple(
        lines[index].strip()
        for index in non_empty_indices[:4]
    )

    # Only remove a fully matching header.
    if actual_header != expected_header:
        return text

    # Record the header lines for removal.
    remove_indices = set(non_empty_indices[:4])

    # Identify the expected page number position.
    if document_id == "nist_sp_800_61r3":

        # Printed page number appears after header.
        number_index = non_empty_indices[4]

    elif document_id == "nist_sp_800_63b_4":

        # Printed page number appears at the bottom.
        number_index = non_empty_indices[-1]

    else:
        return text

    # Retrieve the candidate printed page number.
    candidate = lines[number_index].strip()

    # Calculate the expected Arabic page number.
    offset = NIST_PAGE_OFFSETS[document_id]

    expected_number = page_number - offset

    # Remove Arabic numbering only when
    # the expected value matches.
    if expected_number > 0:

        if candidate == str(expected_number):
            remove_indices.add(number_index)

    # Handle Roman numbering in preliminary pages.
    # Physical page 5 corresponds to Roman page i.
    elif page_number >= 5:

        roman_numbers = (
            "i", "ii", "iii", "iv",
            "v", "vi", "vii",
        )

        roman_index = page_number - 5

        if roman_index < len(roman_numbers):

            if candidate == roman_numbers[roman_index]:
                remove_indices.add(number_index)

    # Reconstruct the document without the
    # identified header and page number lines.
    cleaned_lines = [
        line
        for index, line in enumerate(lines)
        if index not in remove_indices
    ]

    cleaned_text = "\n".join(cleaned_lines)

    # Prevent accidental removal of all content.
    if not cleaned_text.strip():
        return text

    # Normalize whitespace after removal.
    return normalize_text(cleaned_text)


# ============================================================
# 4. MARKDOWN PLAYBOOK CLEANING
# ============================================================

def clean_markdown_text(text: str) -> str:
    """
    Normalize internal Markdown playbooks while
    validating their expected section structure.
    """

    # Apply general normalization.
    text = normalize_text(text)

    # Required sections in our internal playbooks.
    required_sections = {
        "Description",
        "Detection Signals",
        "Required Evidence",
        "Investigation Steps",
        "False Positive Scenarios",
        "Evidence Limitations",
        "Response Recommendations",
        "References",
    }

    # Extract all second-level Markdown headings.
    existing_sections = {
        line[3:].strip()
        for line in text.splitlines()
        if line.startswith("## ")
    }

    # Identify missing sections.
    missing_sections = (
        required_sections - existing_sections
    )

    # Reject incomplete playbook structures.
    if missing_sections:
        raise ValueError(
            f"Missing playbook sections: "
            f"{sorted(missing_sections)}"
        )

    # Preserve normalized Markdown content.
    return text

# ============================================================
# 5. INDIVIDUAL DOCUMENT CLEANING
# ============================================================

def clean_document(document: RAGDocument,) -> RAGDocument:
    """
    Select the appropriate cleaning strategy
    based on document metadata.
    """

    metadata = document.metadata
    content = document.content

    # Clean internal Markdown playbooks.
    if metadata.file_format == "md":

        cleaned_content = clean_markdown_text(
            content
        )

    # Remove CISA-specific boilerplate.
    elif (
        metadata.organization == "CISA"
        and metadata.file_format == "pdf"
    ):

        cleaned_content = clean_cisa_text(
            content
        )

    # Remove NIST-specific headers and footers.
    elif (
        metadata.organization == "NIST"
        and metadata.file_format == "pdf"
    ):

        if metadata.page_number is None:
            raise ValueError(
                "NIST PDF page number is missing."
            )

        cleaned_content = clean_nist_text(
            text=content,
            document_id=metadata.document_id,
            page_number=metadata.page_number,
        )

    # HTML structure is already handled
    # during document loading.
    else:

        cleaned_content = normalize_text(
            content
        )

    # Create a new validated document.
    # Preserve the original document and metadata.
    return RAGDocument(
        content=cleaned_content,
        metadata=metadata.model_copy(deep=True),
    )

# ============================================================
# 6. UNIFIED DOCUMENT CLEANING PIPELINE
# ============================================================

def clean_documents(documents: list[RAGDocument],) -> list[RAGDocument]:

    """
    Clean a collection of RAG documents using
    source-specific cleaning strategies.
    """

    # Prevent processing an empty knowledge base.
    if not documents:
        raise ValueError(
            "No documents provided for cleaning."
        )

    cleaned_documents = []

    for document in documents:

        # Apply the appropriate cleaning strategy.
        cleaned_document = clean_document(
            document
        )

        # Store the cleaned document.
        cleaned_documents.append(
            cleaned_document
        )

    return cleaned_documents