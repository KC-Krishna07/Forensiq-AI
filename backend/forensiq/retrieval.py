import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
from collections import defaultdict
from pathlib import Path

from .config import (
    CHUNK_OVERLAP,
    CHUNK_SIZE,
    EMBEDDING_MODEL,
    FAISS_CACHE_DIR,
    FAISS_INDEX_FILENAME,
    FAISS_METADATA_FILENAME,
)
from .db import connection, is_postgres

_model = None
_index = None
_index_ids = []
_index_fingerprint = None
_chunk_metadata = []
_semantic_error = None
_logger = logging.getLogger(__name__)
_index_lock = threading.RLock()

def _load_embedding_model():
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(EMBEDDING_MODEL, device="cpu")
    return _model


def retrieval_status():
    if _semantic_error:
        semantic = {"status": "unavailable", "reason": _semantic_error}
    elif _model is None:
        semantic = {"status": "not_loaded"}
    else:
        semantic = {"status": "available", "model": EMBEDDING_MODEL}
    return {"keyword": {"status": "available", "engine": "SQLite FTS5"}, "semantic": semantic}


def _all_records(case_id: int | None = None):
    case_id = 1 if case_id is None else case_id
    with connection() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT r.id, r.evidence_file_id, r.source_ref, r.record_type, r.content, "
            "r.timestamp, e.filename, e.sha256, e.case_id "
            "FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? ORDER BY r.id",
            (case_id,)
        ).fetchall()]


def _chunk_records(records):
    step = CHUNK_SIZE - CHUNK_OVERLAP
    if step <= 0:
        raise ValueError("Chunk overlap must be smaller than chunk size.")
    chunks = []
    texts = []
    for record in records:
        content = record["content"] or ""
        for chunk_index, char_start in enumerate(range(0, len(content), step)):
            char_end = min(char_start + CHUNK_SIZE, len(content))
            chunks.append({
                "record_id": record["id"],
                "chunk_index": chunk_index,
                "char_start": char_start,
                "char_end": char_end
            })
            texts.append(content[char_start:char_end])
            if char_end == len(content):
                break
    return chunks, texts


def _records_fingerprint(records):
    fingerprint_data = {
        "embedding_model": EMBEDDING_MODEL,
        "chunk_size": CHUNK_SIZE,
        "chunk_overlap": CHUNK_OVERLAP,
        "records": [
            {
                "record_id": record["id"],
                "case_id": record.get("case_id"),
                "content": record["content"] or ""
            }
            for record in records
        ]
    }
    encoded = json.dumps(
        fingerprint_data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _cache_index_path(fingerprint):
    configured = Path(FAISS_INDEX_FILENAME)
    return FAISS_CACHE_DIR / (
        f"{configured.stem}.{fingerprint[:16]}{configured.suffix or '.faiss'}"
    )


def _cache_metadata_path(fingerprint):
    configured = Path(FAISS_METADATA_FILENAME)
    return FAISS_CACHE_DIR / (
        f"{configured.stem}.{fingerprint[:16]}{configured.suffix or '.json'}"
    )


def _load_cached_index(faiss, fingerprint, records, expected_chunks):
    metadata_path = _cache_metadata_path(fingerprint)
    if not metadata_path.is_file():
        return None
    try:
        with metadata_path.open("r", encoding="utf-8") as file:
            metadata = json.load(file)
        if (
            metadata.get("fingerprint") != fingerprint
            or metadata.get("embedding_model") != EMBEDDING_MODEL
            or metadata.get("chunk_size") != CHUNK_SIZE
            or metadata.get("chunk_overlap") != CHUNK_OVERLAP
            or metadata.get("record_ids") != [record["id"] for record in records]
        ):
            return None
        chunks = metadata.get("chunks")
        filename = metadata.get("index_filename")
        if chunks != expected_chunks or not isinstance(filename, str):
            return None
        if (
            Path(filename).name != filename
            or filename != _cache_index_path(fingerprint).name
        ):
            return None
        index_path = FAISS_CACHE_DIR / filename
        if not index_path.is_file():
            return None
        index = faiss.read_index(str(index_path))
        if index.ntotal != len(chunks):
            return None
        return index, chunks
    except Exception as exc:
        _logger.warning(
            "Could not read the cached semantic index (%s); rebuilding it.",
            type(exc).__name__,
            exc_info=True
        )
        return None


def _persist_index(faiss, index, fingerprint, records, chunks):
    index_path = _cache_index_path(fingerprint)
    metadata_path = _cache_metadata_path(fingerprint)
    temporary_index = index_path.with_name(f"{index_path.name}.{os.getpid()}.tmp")
    temporary_metadata = metadata_path.with_name(
        f"{metadata_path.name}.{os.getpid()}.tmp"
    )
    try:
        FAISS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        faiss.write_index(index, str(temporary_index))
        os.replace(temporary_index, index_path)
        metadata = {
            "fingerprint": fingerprint,
            "embedding_model": EMBEDDING_MODEL,
            "chunk_size": CHUNK_SIZE,
            "chunk_overlap": CHUNK_OVERLAP,
            "record_ids": [record["id"] for record in records],
            "index_filename": index_path.name,
            "chunks": chunks
        }
        with temporary_metadata.open("w", encoding="utf-8") as file:
            json.dump(metadata, file, ensure_ascii=False, separators=(",", ":"))
        os.replace(temporary_metadata, metadata_path)
    except Exception as exc:
        _logger.warning(
            "Could not persist the semantic index (%s); using the in-memory index.",
            type(exc).__name__,
            exc_info=True
        )
    finally:
        for temporary_path in (temporary_index, temporary_metadata):
            if temporary_path.exists():
                try:
                    temporary_path.unlink()
                except OSError as exc:
                    _logger.warning(
                        "Could not remove temporary semantic cache file (%s).",
                        type(exc).__name__
                    )


def _get_or_build_index(faiss, np, model, records, chunks, texts, fingerprint):
    global _index, _index_ids, _index_fingerprint, _chunk_metadata
    if _index is not None and _index_fingerprint == fingerprint:
        return _index, _chunk_metadata

    cached = _load_cached_index(faiss, fingerprint, records, chunks)
    if cached:
        index, chunk_metadata = cached
    else:
        vectors = model.encode(
            texts,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False
        )
        vectors = np.asarray(vectors, dtype="float32")
        index = faiss.IndexFlatIP(vectors.shape[1])
        index.add(vectors)
        chunk_metadata = chunks
        _persist_index(faiss, index, fingerprint, records, chunk_metadata)
    _index = index
    _index_ids = [record["id"] for record in records]
    _index_fingerprint = fingerprint
    _chunk_metadata = chunk_metadata
    return _index, _chunk_metadata


def _semantic_rank(query, records, top_k):
    global _semantic_error
    if not records or top_k <= 0 or _semantic_error:
        return []
    try:
        import faiss
        import numpy as np
        chunks, texts = _chunk_records(records)
        if not chunks:
            return []
        fingerprint = _records_fingerprint(records)
        with _index_lock:
            model = _load_embedding_model()
            index, chunk_metadata = _get_or_build_index(
                faiss, np, model, records, chunks, texts, fingerprint
            )
            query_vector = model.encode(
                [query], normalize_embeddings=True, convert_to_numpy=True
            )
            query_vector = np.asarray(query_vector, dtype="float32")
            record_by_id = {record["id"]: record for record in records}
            search_count = min(index.ntotal, max(top_k * 4, top_k))
            best_by_record = {}
            while search_count:
                scores, indices = index.search(query_vector, search_count)
                for score, chunk_id in zip(scores[0], indices[0]):
                    chunk_id = int(chunk_id)
                    if chunk_id < 0:
                        continue
                    chunk = chunk_metadata[chunk_id]
                    record_id = chunk["record_id"]
                    if record_id not in record_by_id or record_id in best_by_record:
                        continue
                    record = record_by_id[record_id]
                    char_start = chunk["char_start"]
                    char_end = chunk["char_end"]
                    best_by_record[record_id] = (
                        float(score),
                        {
                            **record,
                            "matched_excerpt": record["content"][char_start:char_end],
                            "matched_chunk": {
                                "chunk_index": chunk["chunk_index"],
                                "char_start": char_start,
                                "char_end": char_end
                            }
                        }
                    )
                if len(best_by_record) >= top_k or search_count >= index.ntotal:
                    break
                search_count = min(index.ntotal, search_count * 2)
            ordered = sorted(
                best_by_record.values(),
                key=lambda item: (-item[0], item[1]["id"])
            )[:top_k]
            return [(record, score) for score, record in ordered]
    except Exception as exc:
        _semantic_error = type(exc).__name__
        _logger.warning(
            "Semantic retrieval is unavailable (%s); continuing with keyword retrieval.",
            _semantic_error,
            exc_info=True
        )
        return []


def hybrid_search(query: str, top_k: int = 8, case_id: int | None = None):
    query = query.strip()
    if not query:
        return []
    case_id = 1 if case_id is None else case_id
    records = _all_records(case_id)
    keyword = []
    terms = [t for t in re.findall(r"[A-Za-z0-9_@.-]+", query) if len(t) > 1]
    if terms:
        # FTS5 query: OR between safely quoted terms.
        fts_query = " OR ".join('"' + t.replace('"', '""') + '"' for t in terms[:12])
        try:
            with connection() as conn:
                if is_postgres():
                    pattern = f"%{query}%"
                    rows = conn.execute(
                        "SELECT CAST(f.record_id AS INTEGER) AS id, "
                        "ts_rank(to_tsvector('simple', COALESCE(f.content, '') || ' ' || "
                        "COALESCE(f.record_type, '') || ' ' || COALESCE(f.filename, '')), "
                        "plainto_tsquery('simple', ?))::DOUBLE PRECISION AS score "
                        "FROM records_fts f JOIN records r ON r.id=CAST(f.record_id AS INTEGER) "
                        "JOIN evidence_files e ON e.id=r.evidence_file_id "
                        "WHERE (to_tsvector('simple', COALESCE(f.content, '') || ' ' || "
                        "COALESCE(f.record_type, '') || ' ' || COALESCE(f.filename, '')) "
                        "@@ plainto_tsquery('simple', ?) OR f.content ILIKE ? "
                        "OR f.record_type ILIKE ? OR f.filename ILIKE ?) "
                        "AND e.case_id=? ORDER BY score DESC LIMIT ?",
                        (
                            query, query, pattern, pattern, pattern,
                            case_id, top_k * 4
                        )
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT CAST(f.record_id AS INTEGER) AS id, bm25(records_fts) AS score "
                        "FROM records_fts f JOIN records r ON r.id=CAST(f.record_id AS INTEGER) "
                        "JOIN evidence_files e ON e.id=r.evidence_file_id "
                        "WHERE records_fts MATCH ? AND e.case_id=? ORDER BY score LIMIT ?",
                        (fts_query, case_id, top_k * 4)
                    ).fetchall()
            by_id = {r["id"]: r for r in records}
            keyword = [(by_id[int(row["id"])], float(row["score"])) for row in rows if int(row["id"]) in by_id]
        except (sqlite3.Error, ValueError, RuntimeError):
            # FTS syntax edge cases: fall back to a safe substring scan.
            lowered = query.lower()
            keyword = [(r, 0.0) for r in records if lowered in r["content"].lower()][:top_k * 4]

    semantic = _semantic_rank(query, records, top_k * 4)
    # Reciprocal Rank Fusion: scores from unlike retrieval systems are never directly compared.
    fused = defaultdict(float)
    payload = {}
    for ranked in (keyword, semantic):
        for rank, pair in enumerate(ranked, start=1):
            record = pair[0]
            fused[record["id"]] += 1.0 / (60 + rank)
            payload[record["id"]] = record
    ordered = sorted(fused, key=lambda record_id: (-fused[record_id], record_id))[:top_k]
    return [{**payload[i], "retrieval_score": round(fused[i], 6)} for i in ordered]


def retrieve_by_ids(ids, case_id: int | None = None):
    if not ids:
        return []
    case_id = 1 if case_id is None else case_id
    placeholders = ",".join("?" for _ in ids)
    with connection() as conn:
        rows = conn.execute(
            f"SELECT r.id, r.evidence_file_id, r.source_ref, r.record_type, r.content, r.timestamp, e.filename, e.sha256 "
            f"FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            f"WHERE r.id IN ({placeholders}) AND e.case_id=?",
            (*ids, case_id)
        ).fetchall()
    return [dict(r) for r in rows]


def retrieve_by_evidence_id(evidence_id, case_id: int | None = None, limit=20):
        case_id = 1 if case_id is None else case_id
        with connection() as conn:
            rows = conn.execute(
                "SELECT r.id, r.evidence_file_id, r.source_ref, r.record_type, r.content, r.timestamp, "
                "e.filename, e.sha256 FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
                "WHERE e.id=? AND e.case_id=? ORDER BY r.id LIMIT ?",
                (evidence_id, case_id, limit)
            ).fetchall()
        return [dict(row) for row in rows]
