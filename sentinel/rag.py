"""RAG layer: Chroma (local, free) vector DB. Uses Chroma's built-in MiniLM ONNX embeddings (no extra deps)."""
from . import config

COLLECTION = "security_kb"


def _collection():
    import chromadb
    client = chromadb.PersistentClient(path=config.CHROMA_DIR)
    return client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})


def upsert(ids, docs, metadatas, batch=100):
    col = _collection()
    for i in range(0, len(ids), batch):
        col.upsert(ids=ids[i:i + batch], documents=docs[i:i + batch], metadatas=metadatas[i:i + batch])
    return col.count()


def retrieve(query: str, k: int = 4) -> list:
    col = _collection()
    if col.count() == 0:
        return []
    res = col.query(query_texts=[query], n_results=min(k, col.count()))
    out = []
    for doc, meta, dist in zip(res["documents"][0], res["metadatas"][0], res["distances"][0]):
        out.append({"text": doc, "source": (meta or {}).get("source", "kb"), "distance": round(dist, 3)})
    return out
