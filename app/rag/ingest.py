import os
import glob
import chromadb
from sentence_transformers import SentenceTransformer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOCS_DIR = os.path.join(BASE_DIR, "documents")
CHROMA_DIR = os.path.join(BASE_DIR, "chroma_db")
COLLECTION_NAME = "soc_playbooks"

def ingest_documents():
    print("Loading documents...")
    documents, metadatas, ids = [], [], []

    for path in glob.glob(os.path.join(DOCS_DIR, "*.md")):
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()

        chunks = [c.strip() for c in text.split("\n\n") if c.strip()]
        filename = os.path.basename(path)

        for i, chunk in enumerate(chunks):
            documents.append(chunk)
            metadatas.append({"source": filename, "chunk_id": i})
            ids.append(f"{filename}_chunk_{i}")

    print(f"Loaded {len(documents)} chunks")

    model = SentenceTransformer("all-MiniLM-L6-v2")
    embeddings = model.encode(documents, show_progress_bar=True)

    client = chromadb.PersistentClient(path=CHROMA_DIR)
    collection = client.get_or_create_collection(name=COLLECTION_NAME)

    existing = collection.get()
    if existing["ids"]:
        collection.delete(ids=existing["ids"])

    collection.add(
        documents=documents,
        embeddings=embeddings.tolist(),
        metadatas=metadatas,
        ids=ids
    )

    print(f"✅ Ingested {collection.count()} chunks into ChromaDB at {CHROMA_DIR}")

if __name__ == "__main__":
    ingest_documents()