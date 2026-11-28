"""
Retrieval function for the agent. Given a finding or question, returns
the top-k most relevant chunks from the knowledge base built by
build_index.py.

This is the piece your agent calls right before asking the LLM to
classify/prioritize a finding — the retrieved text gets pasted into
the prompt as grounding context.
"""

from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

DB_DIR = Path(__file__).parent / "chroma_db"
EMBED_MODEL = "all-MiniLM-L6-v2"

_model = None
_collection = None


def _get_model():
    global _model
    if _model is None:
        _model = SentenceTransformer(EMBED_MODEL)
    return _model


def _get_collection():
    global _collection
    if _collection is None:
        client = chromadb.PersistentClient(path=str(DB_DIR))
        _collection = client.get_collection("security_knowledge")
    return _collection


def retrieve(query: str, top_k: int = 3) -> list[dict]:
    """
    Returns up to top_k matches, each as:
        {"text": "...", "source": "wstg_auth.md", "distance": 0.23}
    Lower distance = more relevant.
    """
    model = _get_model()
    collection = _get_collection()

    query_embedding = model.encode([query]).tolist()
    results = collection.query(query_embeddings=query_embedding, n_results=top_k)

    matches = []
    for doc, meta, dist in zip(
        results["documents"][0], results["metadatas"][0], results["distances"][0]
    ):
        matches.append({"text": doc, "source": meta.get("source", "unknown"), "distance": dist})
    return matches


def build_context_block(query: str, top_k: int = 3) -> str:
    """
    Convenience wrapper: retrieves matches and formats them as a single
    text block ready to paste into an LLM prompt.
    """
    matches = retrieve(query, top_k=top_k)
    if not matches:
        return "No relevant reference material found."

    lines = ["Reference material:"]
    for m in matches:
        lines.append(f"\n[Source: {m['source']}]\n{m['text']}")
    return "\n".join(lines)


if __name__ == "__main__":
    # Quick manual test
    test_query = "reflected input in a search parameter with no encoding"
    print(build_context_block(test_query))
