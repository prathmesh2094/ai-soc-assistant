from pathlib import Path
import yaml
from app.schemas.rag import  DocumentMetadata, RAGDocument
import re
from bs4 import BeautifulSoup
import pymupdf
import logging

# Create a module-level logger.
logger = logging.getLogger(__name__)

# ============================================================
# 1. DOCUMENT DIRECTORY CONFIGURATION
# ============================================================

# Resolve the documents directory relative to this file.
# This avoids dependency on the current working directory.

DOCUMENTS_DIR = Path(__file__).resolve().parent / "documents"


# Supported document formats.
SUPPORTED_EXTENSIONS = {
    ".pdf",
    ".html",
    ".md",
}

# ============================================================
# PDF METADATA REGISTRY
# ============================================================

# Stable metadata for our curated PDF references.
# These values remain consistent across re-indexing.

PDF_METADATA_REGISTRY = {

    "NIST.SP.800-61r3.pdf": {
        "document_id": "nist_sp_800_61r3",
        "organization": "NIST",
        "version": "3",
        "source_url": (
            "https://doi.org/10.6028/NIST.SP.800-61r3"
        ),
    },

    "NIST.SP.800-63B-4.pdf": {
        "document_id": "nist_sp_800_63b_4",
        "organization": "NIST",
        "version": "4",
        "source_url": (
            "https://doi.org/10.6028/NIST.SP.800-63B-4"
        ),
    },

    "CISA MultiFactor Auth HDO_040721_508.pdf": {
        "document_id": "cisa_mfa_2021",
        "organization": "CISA",
        "version": "2021-04",
        "source_url": None,
    },

    "fact-sheet-implementing-phishing-resistant-mfa-508c.pdf": {
        "document_id": "cisa_phishing_resistant_mfa",
        "organization": "CISA",
        "version": "2022-10",
        "source_url": None,
    },
}

# ============================================================
# 2. DOCUMENT DISCOVERY
# ============================================================

def discover_documents(
    documents_dir: Path = DOCUMENTS_DIR,
) -> list[Path]:
    """
    Recursively discover supported documents from
    the references and authentication playbooks directories.
    """

    # Ensure the document directory exists.
    if not documents_dir.is_dir():
        raise FileNotFoundError(
            f"Document directory not found: {documents_dir}"
        )

    # Restrict discovery to our current project scope.
    search_directories = [
        documents_dir / "references",
        documents_dir / "playbooks" / "authentication",
    ]

    discovered_files = []

    for directory in search_directories:

        if not directory.is_dir():
            raise FileNotFoundError(
                f"Required directory not found: {directory}"
            )

        # Recursively search all nested directories.
        for file_path in directory.rglob("*"):

            # Ignore directories and unsupported formats.
            if (
                file_path.is_file()
                and file_path.suffix.lower()
                in SUPPORTED_EXTENSIONS
            ):
                discovered_files.append(file_path)

    # Return files in a consistent order.
    return sorted(discovered_files)

# ============================================================
# 3. MARKDOWN DOCUMENT LOADER
# ============================================================

def load_markdown(
    file_path: Path,
    documents_dir: Path = DOCUMENTS_DIR,
) -> list[RAGDocument]:
    """
    Load a Markdown playbook and extract its
    YAML front matter and textual content.

    Returns a list to maintain consistency
    with PDF and HTML loaders.
    """

    # Ensure the file exists.
    if not file_path.is_file():
        raise FileNotFoundError(
            f"Markdown file not found: {file_path}"
        )

    # Prevent unsupported file formats.
    if file_path.suffix.lower() != ".md":
        raise ValueError(
            f"Expected a Markdown file: {file_path}"
        )

    # Read the file.
    # utf-8-sig also handles UTF-8 BOM characters.
    raw_text = file_path.read_text(
        encoding="utf-8-sig"
    )

    # Split the document into individual lines.
    lines = raw_text.splitlines()

    # Validate the opening YAML delimiter.
    if not lines or lines[0].strip() != "---":
        raise ValueError(
            f"Missing YAML front matter: {file_path.name}"
        )

    # Find the closing YAML delimiter.
    closing_index = next(
        (
            index
            for index, line in enumerate(lines[1:], start=1)
            if line.strip() == "---"
        ),
        None,
    )

    if closing_index is None:
        raise ValueError(
            f"Unclosed YAML front matter: {file_path.name}"
        )

    # Separate metadata from actual document content.
    yaml_text = "\n".join(lines[1:closing_index])

    content = "\n".join(
        lines[closing_index + 1:]
    ).strip()

    # Safely convert YAML into a Python dictionary.
    try:
        front_matter = yaml.safe_load(yaml_text)

    except yaml.YAMLError as error:
        raise ValueError(
            f"Invalid YAML in {file_path.name}"
        ) from error

    # Metadata must be a dictionary.
    if not isinstance(front_matter, dict):
        raise ValueError(
            f"Invalid metadata in {file_path.name}"
        )

    # Only allow metadata fields defined
    # in our custom playbook format.
    allowed_fields = {
        "document_id",
        "title",
        "document_type",
        "category",
        "version",
        "mitre_techniques",
    }

    unexpected_fields = set(front_matter) - allowed_fields

    if unexpected_fields:
        raise ValueError(
            f"Unexpected metadata fields: {unexpected_fields}"
        )

    # Ensure this document is a custom playbook.
    if front_matter.get("document_type") != "playbook":
        raise ValueError(
            f"Expected a playbook: {file_path.name}"
        )

    # Reject documents without actual content.
    if not content:
        raise ValueError(
            f"Empty Markdown content: {file_path.name}"
        )

    # Store a portable relative path instead
    # of a machine-specific absolute path.
    relative_path = file_path.resolve().relative_to(
        documents_dir.resolve()
    ).as_posix()

    # Construct and validate standardized metadata.
    metadata = DocumentMetadata(
        **front_matter,
        source=relative_path,
        organization="Internal",
        file_format="md",
    )

    # Create the standardized RAG document.
    document = RAGDocument(content=content, metadata=metadata,)

    # All loaders will follow the same return format.
    return [document]


# ============================================================
# 4. STRUCTURE-AWARE HTML CONTENT EXTRACTION
# ============================================================

def extract_html_content(soup: BeautifulSoup,organization: str,) -> str:
    """
    Extract meaningful HTML content while preserving
    headings, paragraphs, lists and table rows.
    """

    # Select the organization-specific content container.
    if organization == "MITRE":

        container = soup.select_one(
            "div#v-tabContent"
        )

    elif organization == "OWASP":

        container = soup.select_one(
            "article.md-content__inner"
        )

    else:
        raise ValueError(
            f"Unsupported organization: {organization}"
        )

    # Reject unexpected HTML layouts.
    if container is None:
        raise ValueError(
            f"Main content not found for {organization}"
        )

    # --------------------------------------------------------
    # REMOVE UNWANTED HTML ELEMENTS
    # --------------------------------------------------------

    unwanted_tags = [
        "script",
        "style",
        "nav",
        "footer",
        "aside",
        "noscript",
        "svg",
        "button",
    ]

    for tag in container.find_all(unwanted_tags):
        tag.decompose()

    # Remove heading permalink symbols.
    for tag in container.select("a.headerlink"):
        tag.decompose()

    # Remove MITRE breadcrumb navigation.
    if organization == "MITRE":

        for tag in container.select(".breadcrumb"):
            tag.decompose()

    # --------------------------------------------------------
    # PRESERVE TABLE STRUCTURE
    # --------------------------------------------------------

    # Convert each table into readable rows.
    # Separate individual cells using a pipe character.

    for table in container.find_all("table"):

        rows = []

        for row in table.find_all("tr"):

            cells = row.find_all(
                ["th", "td"],
                recursive=False,
            )

            cell_values = []

            for cell in cells:

                # Extract text while preserving inline words.
                cell_text = cell.get_text(
                    separator=" ",
                    strip=True,
                )

                # Normalize excessive whitespace.
                cell_text = re.sub(
                    r"\s+",
                    " ",
                    cell_text,
                )

                cell_values.append(cell_text)

            # Preserve the relationship between cells.
            if any(cell_values):
                rows.append(" | ".join(cell_values))

        # Replace the original table with readable text.
        if rows:
            table.replace_with(
                "\n\n" + "\n".join(rows) + "\n\n"
            )

    # --------------------------------------------------------
    # PRESERVE HEADING HIERARCHY
    # --------------------------------------------------------

    # Convert HTML headings into Markdown-style headings.
    # This will help with section-aware chunking.

    for heading in container.find_all(
        ["h1", "h2", "h3", "h4", "h5", "h6"]
    ):

        level = int(heading.name[1])

        heading_text = heading.get_text(
            separator=" ",
            strip=True,
        )

        markdown_heading = (
            "#" * level + " " + heading_text
        )

        heading.replace_with(
            "\n\n" + markdown_heading + "\n\n"
        )

    # --------------------------------------------------------
    # PRESERVE LIST ITEMS
    # --------------------------------------------------------

    for item in container.find_all("li"):

        # Add a bullet and preserve item boundaries.
        item.insert_before("\n- ")
        item.insert_after("\n")

    # --------------------------------------------------------
    # PRESERVE PARAGRAPH BOUNDARIES
    # --------------------------------------------------------

    for paragraph in container.find_all("p"):

        paragraph.insert_before("\n\n")
        paragraph.insert_after("\n\n")

    # Preserve explicit HTML line breaks.
    for line_break in container.find_all("br"):
        line_break.replace_with("\n")

    # Preserve boundaries between block containers.
    for block in container.find_all(
        ["div", "section", "blockquote"]
    ):
        block.insert_before("\n")
        block.insert_after("\n")

    # --------------------------------------------------------
    # EXTRACT AND NORMALIZE TEXT
    # --------------------------------------------------------

    # Empty separator preserves inline text relationships.
    # Structural boundaries have already been inserted above.
    text = container.get_text(
        separator="",
        strip=False,
    )

    # Collapse unnecessary horizontal whitespace.
    text = re.sub(r"[ \t]+", " ", text)

    # Remove surrounding whitespace from individual lines.
    text = "\n".join(
        line.strip()
        for line in text.splitlines()
    )

    # Reduce excessive blank lines.
    text = re.sub(r"\n{3,}", "\n\n", text)

    # Remove surrounding whitespace.
    text = text.strip()
    # Remove standalone information icons
    # remaining from the MITRE website.
    if organization == "MITRE":
        text = re.sub(r"(?m)^[ \t]*ⓘ[ \t]*$", "", text,)

    # Normalize blank lines after removal.
    text = re.sub(r"\n{3,}", "\n\n", text)

    # Reject empty extracted documents.
    if not text:
        raise ValueError(
            f"Empty HTML content for {organization}"
        )

    return text

# ============================================================
# 5. HTML METADATA EXTRACTION
# ============================================================

def extract_html_metadata( soup: BeautifulSoup,file_path: Path,documents_dir: Path = DOCUMENTS_DIR,) -> DocumentMetadata:
    """
    Extract standardized metadata from
    MITRE and OWASP HTML documents.
    """

    # Identify the organization using
    # the parent directory name.
    organization = file_path.parent.name.upper()

    # Generate a portable relative source path.
    relative_path = file_path.resolve().relative_to(
        documents_dir.resolve()
    ).as_posix()

    # Extract the HTML page title.
    title_tag = soup.find("title")

    if title_tag is None:
        raise ValueError(
            f"Missing HTML title: {file_path.name}"
        )

    raw_title = title_tag.get_text(
        separator=" ",
        strip=True,
    )

    # Default metadata values.
    mitre_techniques = []
    source_url = None

    # --------------------------------------------------------
    # MITRE ATT&CK METADATA
    # --------------------------------------------------------

    if organization == "MITRE":

        # Extract technique IDs such as:
        # T1110, T1110.001, T1078.
        match = re.search(
            r"\bT\d{4}(?:\.\d{3})?\b",
            raw_title,
        )

        if not match:
            raise ValueError(
                f"MITRE technique ID missing: {file_path.name}"
            )

        technique_id = match.group()

        mitre_techniques = [technique_id]

        # Generate a stable document identifier.
        document_id = (
            "mitre_"
            + technique_id.lower().replace(".", "_")
        )

        # Remove unnecessary website title information.
        title = raw_title.split(",")[0].strip()

        # Convert T1110.001 into T1110/001.
        technique_path = technique_id.replace(".", "/")

        # Construct the official MITRE technique URL.
        source_url = (
            "https://attack.mitre.org/techniques/"
            f"{technique_path}/"
        )

    # --------------------------------------------------------
    # OWASP METADATA
    # --------------------------------------------------------

    elif organization == "OWASP":

        # Remove website branding from the title.
        title = raw_title.split(
            " - OWASP"
        )[0].strip()

        # Convert the title into a stable identifier.
        slug = re.sub(
            r"[^a-z0-9]+",
            "_",
            title.lower(),
        ).strip("_")

        if not slug:
            raise ValueError(
                f"Invalid OWASP title: {file_path.name}"
            )

        document_id = f"owasp_{slug}"

        # Extract the original published URL.
        canonical = soup.find(
            "link",
            rel="canonical",
        )

        if canonical:
            source_url = canonical.get("href")

    else:
        raise ValueError(
            f"Unsupported organization: {organization}"
        )

    # --------------------------------------------------------
    # STANDARDIZED METADATA CREATION
    # --------------------------------------------------------

    return DocumentMetadata(
        document_id=document_id,
        title=title,
        source=relative_path,
        organization=organization,
        document_type="reference",
        file_format="html",
        category="authentication",
        mitre_techniques=mitre_techniques,
        source_url=source_url,
    )

# ============================================================
# 6. HTML DOCUMENT LOADER
# ============================================================

def load_html(file_path: Path,documents_dir: Path = DOCUMENTS_DIR,) -> list[RAGDocument]:
    """
    Load an HTML reference document and convert
    it into a standardized RAGDocument.
    """

    # Check whether the file exists.
    if not file_path.is_file():
        raise FileNotFoundError(
            f"HTML file not found: {file_path}"
        )

    # Validate the file extension.
    if file_path.suffix.lower() != ".html":
        raise ValueError(
            f"Expected an HTML file: {file_path}"
        )

    # Read the downloaded HTML document.
    raw_html = file_path.read_text(
        encoding="utf-8-sig"
    )

    # Reject empty HTML files.
    if not raw_html.strip():
        raise ValueError(
            f"Empty HTML file: {file_path.name}"
        )

    # Parse the HTML document once.
    soup = BeautifulSoup(
        raw_html,
        "html.parser",
    )

    # Extract and validate metadata first,
    # before content extraction modifies the HTML tree.
    metadata = extract_html_metadata(
        soup=soup,
        file_path=file_path,
        documents_dir=documents_dir,
    )

    # Extract relevant textual content.
    content = extract_html_content(
        soup=soup,
        organization=metadata.organization,
    )

    # Create the standardized RAG document.
    document = RAGDocument(
        content=content,
        metadata=metadata,
    )

    # Maintain consistency with other loaders.
    return [document]

# ============================================================
# 7. PDF METADATA EXTRACTION
# ============================================================

def extract_pdf_metadata(
    pdf: pymupdf.Document,
    file_path: Path,
    page_number: int,
    documents_dir: Path = DOCUMENTS_DIR,
) -> DocumentMetadata:

    """
    Extract standardized metadata for
    an individual PDF page.
    """

    # Retrieve curated document information.
    registry_entry = PDF_METADATA_REGISTRY.get(
        file_path.name
    )

    # Reject unregistered PDF documents.
    if registry_entry is None:
        raise ValueError(
            f"Unregistered PDF: {file_path.name}"
        )

    # Identify the organization from the folder.
    organization = file_path.parent.name.upper()

    # Verify that the document is stored
    # under the correct organization.
    if organization != registry_entry["organization"]:
        raise ValueError(
            f"Organization mismatch: {file_path.name}"
        )

    # Validate the physical PDF page number.
    if not 1 <= page_number <= len(pdf):
        raise ValueError(
            f"Invalid page number: {page_number}"
        )

    # Retrieve embedded PDF metadata.
    embedded_metadata = pdf.metadata or {}

    # Extract the embedded document title.
    title = (
        embedded_metadata.get("title") or ""
    ).strip()

    # Use the filename if the title is missing.
    if not title:
        title = file_path.stem.replace("_", " ")

    # Generate a portable relative source path.
    relative_path = file_path.resolve().relative_to(
        documents_dir.resolve()
    ).as_posix()

    # Create standardized metadata.
    return DocumentMetadata(
        document_id=registry_entry["document_id"],
        title=title,
        source=relative_path,
        organization=organization,
        document_type="reference",
        file_format="pdf",
        category="authentication",
        version=registry_entry["version"],
        source_url=registry_entry["source_url"],
        page_number=page_number,
    )

# ============================================================
# 8. PDF DOCUMENT LOADER
# ============================================================

def load_pdf(file_path: Path,documents_dir: Path = DOCUMENTS_DIR,) -> list[RAGDocument]:

    """
    Load a PDF document and create one standardized
    RAGDocument for every non-empty page.
    """

    # Validate file existence.
    if not file_path.is_file():
        raise FileNotFoundError(
            f"PDF file not found: {file_path}"
        )

    # Validate the file extension.
    if file_path.suffix.lower() != ".pdf":
        raise ValueError(
            f"Expected a PDF file: {file_path}"
        )

    # Store successfully extracted pages.
    documents = []

    # Open the PDF and automatically release
    # resources after processing.
    with pymupdf.open(file_path) as pdf:

        # Reject password-protected PDFs.
        if pdf.needs_pass:
            raise ValueError(
                f"Password-protected PDF: {file_path.name}"
            )

        # Reject PDFs without pages.
        if len(pdf) == 0:
            raise ValueError(
                f"PDF contains no pages: {file_path.name}"
            )

        # Process each page individually.
        for page in pdf:

            # Convert zero-based indexing into
            # human-readable page numbering.
            page_number = page.number + 1

            # Extract textual content.
            text = page.get_text("text")

            # Remove excessive horizontal whitespace.
            text = re.sub(r"[ \t]+", " ", text)

            # Remove unnecessary whitespace
            # at the beginning and end of each line.
            text = "\n".join(
                line.strip()
                for line in text.splitlines()
            )

            # Reduce excessive blank lines.
            text = re.sub(r"\n{3,}", "\n\n", text)

            text = text.strip()

            # Record pages without extractable text.
            # These pages may require OCR.
            if not text:

                logger.warning(
                    "No extractable text in %s, page %d. "
                    "Skipping page.",
                    file_path.name,
                    page_number,
                )

                continue

            # Extract standardized page metadata.
            metadata = extract_pdf_metadata(
                pdf=pdf,
                file_path=file_path,
                page_number=page_number,
                documents_dir=documents_dir,
            )

            # Create a validated RAG document.
            document = RAGDocument(
                content=text,
                metadata=metadata,
            )

            documents.append(document)

    # Prevent completely unreadable PDFs
    # from entering the knowledge base.
    if not documents:
        raise ValueError(
            f"No readable pages found: {file_path.name}"
        )

    return documents

# ============================================================
# 9. UNIFIED DOCUMENT LOADER
# ============================================================

def load_all_documents(documents_dir: Path = DOCUMENTS_DIR,) -> list[RAGDocument]:

    """
    Discover and load all supported knowledge-base
    documents into a standardized format.
    """

    # Discover supported documents.
    files = discover_documents(documents_dir)

    # Prevent ingestion of an empty knowledge base.
    if not files:
        raise ValueError(
            "No supported documents found."
        )

    # Map each file extension to its dedicated loader.
    loaders = {
        ".md": load_markdown,
        ".html": load_html,
        ".pdf": load_pdf,
    }

    # Store all standardized documents.
    all_documents = []

    # Track document IDs and their original sources.
    document_sources = {}

    # Track unique document-page combinations.
    seen_records = set()

    for file_path in files:

        extension = file_path.suffix.lower()

        # Select the appropriate loader.
        loader = loaders.get(extension)

        if loader is None:
            raise ValueError(
                f"Unsupported file format: {extension}"
            )

        logger.info(
            "Loading document: %s",
            file_path.name,
        )

        # Execute the selected loader.
        documents = loader(
            file_path=file_path,
            documents_dir=documents_dir,
        )

        # Reject loaders returning empty results.
        if not documents:
            raise ValueError(
                f"No content loaded from {file_path.name}"
            )

        # Validate document identity and integrity.
        for document in documents:

            metadata = document.metadata

            document_id = metadata.document_id
            source = metadata.source
            page_number = metadata.page_number

            # Prevent different source files from
            # sharing the same document ID.
            if (
                document_id in document_sources
                and document_sources[document_id] != source
            ):
                raise ValueError(
                    f"Conflicting document ID: {document_id}"
                )

            document_sources[document_id] = source

            # Create a unique record identifier.
            record_key = (
                document_id,
                page_number,
            )

            # Prevent duplicate pages or documents.
            if record_key in seen_records:
                raise ValueError(
                    f"Duplicate document record: {record_key}"
                )

            seen_records.add(record_key)

            # Store the validated document.
            all_documents.append(document)

    logger.info(
        "Loaded %d document records from %d files.",
        len(all_documents),
        len(files),
    )

    return all_documents