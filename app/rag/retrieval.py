import os
import chromadb
from sentence_transformers import SentenceTransformer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CHROMA_DIR = os.path.join(BASE_DIR, "chroma_db")
COLLECTION_NAME = "soc_playbooks"

_model = None
_collection = None

def _load():
    global _model, _collection
    if _model is None:
        _model = SentenceTransformer("all-MiniLM-L6-v2")
    if _collection is None:
        client = chromadb.PersistentClient(path=CHROMA_DIR)
        _collection = client.get_or_create_collection(name=COLLECTION_NAME)
    return _model, _collection

def search_soc_knowledgebase(query: str, n_results: int = 2) -> list:
    """
    Search the SOC knowledge base and return a list of dicts with text and source.
    """
    model, collection = _load()
    query_embedding = model.encode([query]).tolist()

    results = collection.query(
        query_embeddings=query_embedding,
        n_results=n_results
    )

    output = []
    if results["documents"]:
        for i in range(len(results["documents"][0])):
            output.append({
                "text": results["documents"][0][i],
                "source": results["metadatas"][0][i].get("source"),
                "chunk_id": results["metadatas"][0][i].get("chunk_id")
            })
    return output