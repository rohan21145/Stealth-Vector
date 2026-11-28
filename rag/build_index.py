"""
Builds a local vector index from free, open security reference docs
(OWASP WSTG, OWASP Top 10, CWE descriptions, your own lab notes).

Put plain-text or markdown files in rag/sources/ — one file per topic
is fine, or a few big files. This script chunks them, embeds each
chunk, and stores everything in a local Chroma database.

No copyrighted book text goes in here — only material you've written
yourself, or freely licensed references (OWASP docs, public CVE/CWE
descriptions, your own lab run logs).

Run:
    pip install chromadb sentence-transformers
    python build_index.py
"""

import os
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

SOURCES_DIR = Path(__file__).parent / "sources"
DB_DIR = Path(__file__).parent / "chroma_db"
CHUNK_SIZE = 800      # characters per chunk — roughly a paragraph or two
CHUNK_OVERLAP = 100    # overlap so a concept split across chunks isn't lost

EMBED_MODEL = "all-MiniLM-L6-v2"  # small, fast, free, runs on CPU


def chunk_text(text: str, chunk_size: int, overlap: int) -> list[str]:
    chunks = []
    start = 0
    while start < len(text):
        end = start + chunk_size
        chunks.append(text[start:end].strip())
        start += chunk_size - overlap
    return [c for c in chunks if c]  # drop empty chunks


def load_source_files() -> list[tuple[str, str]]:
    """Returns list of (filename, full_text) for every .txt/.md file in sources/."""
    docs = []
    for path in SOURCES_DIR.glob("**/*"):
        if path.suffix.lower() in (".txt", ".md"):
            docs.append((path.name, path.read_text(encoding="utf-8")))
    return docs


def main():
    if not SOURCES_DIR.exists() or not any(SOURCES_DIR.iterdir()):
        print(f"No source files found in {SOURCES_DIR}. Add .txt/.md files first.")
        return

    print("Loading embedding model...")
    model = SentenceTransformer(EMBED_MODEL)

    print("Setting up vector store...")
    client = chromadb.PersistentClient(path=str(DB_DIR))
    collection = client.get_or_create_collection("security_knowledge")

    docs = load_source_files()
    print(f"Found {len(docs)} source file(s): {[d[0] for d in docs]}")

    all_chunks, all_ids, all_metadata = [], [], []
    for filename, text in docs:
        chunks = chunk_text(text, CHUNK_SIZE, CHUNK_OVERLAP)
        for i, chunk in enumerate(chunks):
            all_chunks.append(chunk)
            all_ids.append(f"{filename}::{i}")
            all_metadata.append({"source": filename, "chunk_index": i})

    print(f"Embedding {len(all_chunks)} chunks...")
    embeddings = model.encode(all_chunks, show_progress_bar=True).tolist()

    # Chroma upsert in batches (safe to re-run — it dedupes by id)
    batch_size = 100
    for i in range(0, len(all_chunks), batch_size):
        collection.upsert(
            ids=all_ids[i:i + batch_size],
            embeddings=embeddings[i:i + batch_size],
            documents=all_chunks[i:i + batch_size],
            metadatas=all_metadata[i:i + batch_size],
        )

    print(f"Done. Indexed {len(all_chunks)} chunks into {DB_DIR}")


if __name__ == "__main__":
    main()
