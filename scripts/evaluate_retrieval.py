"""Evaluate the included fictional event export in an isolated temporary database."""
import argparse
import csv
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from forensiq import db, ingest, retrieval
from forensiq.analysis import get_corpus_summary, get_timeline
from forensiq.ingest import ingest_file
from forensiq.rag import investigate


DEFAULT_QUERIES = [
    {
        "label": "Known transaction",
        "query": "TX-000003",
        "expected_substrings": ["TX-000003"],
        "case_id": 1
    },
    {
        "label": "Known case reference",
        "query": "Q-00000",
        "expected_substrings": ["Q-00000"],
        "case_id": 1
    },
    {
        "label": "Known email address",
        "query": "maya.rao@example.test",
        "expected_substrings": ["maya.rao@example.test"],
        "case_id": 1
    },
    {
        "label": "Known website path",
        "query": "portal.example.test/login",
        "expected_substrings": ["portal.example.test/login"],
        "case_id": 1
    },
]


def _normalized(value):
    return " ".join(value.split()).casefold()


def _entity_set(record):
    return {
        (str(entity.get("type", "")), str(entity.get("value", "")).casefold())
        for entity in json.loads(record["entities_json"] or "[]")
        if isinstance(entity, dict) and entity.get("type") and entity.get("value")
    }


def _load_queries(path):
    if path is None:
        queries = DEFAULT_QUERIES
    else:
        payload = json.loads(path.read_text(encoding="utf-8"))
        queries = payload.get("queries") if isinstance(payload, dict) else payload
    if not isinstance(queries, list) or not queries:
        raise ValueError("The labelled query file must contain a non-empty query list.")
    normalized = []
    for index, item in enumerate(queries, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Query entry {index} must be a JSON object.")
        label = item.get("label")
        query = item.get("query")
        record_ids = item.get("expected_record_ids", [])
        substrings = item.get("expected_substrings", [])
        case_id = item.get("case_id")
        if not isinstance(label, str) or not label.strip():
            raise ValueError(f"Query entry {index} needs a non-empty label.")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"Query entry {index} needs a non-empty query.")
        if not isinstance(record_ids, list) or any(
            not isinstance(value, int) or isinstance(value, bool) or value < 1
            for value in record_ids
        ):
            raise ValueError(f"Query entry {index} expected_record_ids must be positive integers.")
        if not isinstance(substrings, list) or any(
            not isinstance(value, str) or not value.strip() for value in substrings
        ):
            raise ValueError(f"Query entry {index} expected_substrings must be non-empty strings.")
        if not record_ids and not substrings:
            raise ValueError(
                f"Query entry {index} needs expected_record_ids or expected_substrings."
            )
        if case_id is not None and (
            not isinstance(case_id, int) or isinstance(case_id, bool) or case_id < 1
        ):
            raise ValueError(f"Query entry {index} case_id must be a positive integer or null.")
        normalized.append({
            "label": label.strip(),
            "query": query.strip(),
            "expected_record_ids": record_ids,
            "expected_substrings": [value.strip() for value in substrings],
            "case_id": case_id
        })
    labels = [item["label"] for item in normalized]
    if len(set(labels)) != len(labels):
        raise ValueError("Query labels must be unique.")
    return normalized


def _ranking_metrics(results, relevant_ids):
    result_ids = [record["id"] for record in results[:5]]
    first_relevant_rank = next(
        (rank for rank, record_id in enumerate(result_ids, start=1)
         if record_id in relevant_ids),
        None
    )
    recall = len(set(result_ids) & relevant_ids) / len(relevant_ids)
    reciprocal_rank = 1 / first_relevant_rank if first_relevant_rank else 0
    return recall, reciprocal_rank


def evaluate(sample_path, contacts_path, allow_semantic, queries_path=None):
    if not sample_path.is_file():
        raise FileNotFoundError(
            f"Synthetic dataset not found: {sample_path}. Generate it with "
            "'python scripts/generate_synthetic_data.py'."
        )
    contacts = json.loads(contacts_path.read_text(encoding="utf-8"))
    queries = _load_queries(queries_path)
    old_db_path = db.DB_PATH
    old_upload_dir = ingest.UPLOAD_DIR
    old_cache_dir = retrieval.FAISS_CACHE_DIR
    old_semantic_rank = retrieval._semantic_rank
    old_model = retrieval._model
    old_index = retrieval._index
    old_index_ids = retrieval._index_ids
    old_index_fingerprint = retrieval._index_fingerprint
    old_chunk_metadata = retrieval._chunk_metadata
    old_semantic_error = retrieval._semantic_error
    offline_environment = {
        key: os.environ.get(key)
        for key in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")
    }
    try:
        with tempfile.TemporaryDirectory(prefix="forensiq-evaluation-") as directory:
            temp_root = Path(directory)
            db.DB_PATH = temp_root / "evaluation.db"
            ingest.UPLOAD_DIR = temp_root / "evidence"
            ingest.UPLOAD_DIR.mkdir()
            retrieval.FAISS_CACHE_DIR = temp_root / "index" / "faiss"
            retrieval.FAISS_CACHE_DIR.mkdir(parents=True)
            retrieval._model = None
            retrieval._index = None
            retrieval._index_ids = []
            retrieval._index_fingerprint = None
            retrieval._chunk_metadata = []
            retrieval._semantic_error = None
            db.init_db()
            case_ids = {1} | {
                item["case_id"] for item in queries if item["case_id"] is not None
            }
            with db.connection() as conn:
                now = db._now()
                for case_id in sorted(case_ids):
                    conn.execute(
                        "INSERT OR IGNORE INTO cases"
                        "(id, case_number, name, description, status, created_at, updated_at) "
                        "VALUES (?, ?, ?, '', 'open', ?, ?)",
                        (case_id, f"CASE-EVAL-{case_id}", f"Evaluation case {case_id}", now, now)
                    )
            imported_by_case = {}
            records_by_case = {}
            record_by_id_by_case = {}
            for case_id in sorted(case_ids):
                imported = ingest_file(sample_path, filename=sample_path.name, case_id=case_id)
                if imported["extraction_status"] != "success":
                    raise RuntimeError(f"Synthetic data extraction failed: {imported['error']}")
                imported_by_case[case_id] = imported
                with db.connection() as conn:
                    case_records = conn.execute(
                        "SELECT r.id, r.source_ref, r.content, r.event_type, r.entities_json "
                        "FROM records r WHERE r.evidence_file_id=? ORDER BY r.id",
                        (imported["id"],)
                    ).fetchall()
                records_by_case[case_id] = [dict(row) for row in case_records]
                record_by_id_by_case[case_id] = {
                    row["id"]: row for row in records_by_case[case_id]
                }
            if allow_semantic:
                os.environ["HF_HUB_OFFLINE"] = "1"
                os.environ["TRANSFORMERS_OFFLINE"] = "1"
                semantic_rankings = {}
                for item in queries:
                    case_id = item["case_id"] or 1
                    semantic_rankings[item["label"]] = retrieval._semantic_rank(
                        item["query"], retrieval._all_records(case_id), 5
                    )
                semantic_available = (
                    retrieval._model is not None and retrieval._semantic_error is None
                )
            else:
                semantic_rankings = {}
                semantic_available = False
            mode_scores = {
                mode: {"recalls": [], "reciprocal_ranks": []}
                for mode in ("fts5", "semantic", "hybrid")
            }
            citation_total = 0
            citation_correct = 0
            for item in queries:
                query = item["query"]
                case_id = item["case_id"] or 1
                records = records_by_case[case_id]
                expected_ids = set(item["expected_record_ids"])
                missing_ids = expected_ids - set(record_by_id_by_case[case_id])
                if missing_ids:
                    raise ValueError(
                        f"Query {item['label']!r} refers to missing record IDs: "
                        f"{sorted(missing_ids)} in case {case_id}."
                    )
                substrings = [value.casefold() for value in item["expected_substrings"]]
                relevant_ids = expected_ids | {
                    row["id"] for row in records
                    if any(value in row["content"].casefold() for value in substrings)
                }
                if not relevant_ids:
                    raise ValueError(
                        f"No labelled relevant records for query {item['label']!r} "
                        f"in case {case_id}."
                    )

                original_rank = retrieval._semantic_rank
                retrieval._semantic_rank = lambda *_args: []
                try:
                    fts_results = retrieval.hybrid_search(query, top_k=5, case_id=case_id)
                finally:
                    retrieval._semantic_rank = original_rank
                semantic_results = [
                    record for record, _score in semantic_rankings.get(item["label"], [])
                ]
                if semantic_available:
                    hybrid_results = retrieval.hybrid_search(
                        query, top_k=5, case_id=case_id
                    )
                else:
                    retrieval._semantic_rank = lambda *_args: []
                    try:
                        hybrid_results = retrieval.hybrid_search(
                            query, top_k=5, case_id=case_id
                        )
                    finally:
                        retrieval._semantic_rank = original_rank
                for mode, results in (
                    ("fts5", fts_results),
                    ("semantic", semantic_results),
                    ("hybrid", hybrid_results)
                ):
                    if mode == "semantic" and not semantic_available:
                        continue
                    recall, reciprocal_rank = _ranking_metrics(results, relevant_ids)
                    mode_scores[mode]["recalls"].append(recall)
                    mode_scores[mode]["reciprocal_ranks"].append(reciprocal_rank)

                original_rank = retrieval._semantic_rank
                if not semantic_available:
                    retrieval._semantic_rank = lambda *_args: []
                try:
                    answer = investigate(query, top_k=5, case_id=case_id)
                finally:
                    retrieval._semantic_rank = original_rank
                for citation in answer["citations"]:
                    citation_total += 1
                    source = record_by_id_by_case[case_id].get(citation["record_id"])
                    if (
                        source
                        and citation["evidence_id"] == imported_by_case[case_id]["id"]
                        and _normalized(citation["excerpt"].strip("…")) in _normalized(source["content"])
                        and citation["record_id"] in relevant_ids
                    ):
                        citation_correct += 1

            records = records_by_case[1]
            imported = imported_by_case[1]
            with sample_path.open("r", encoding="utf-8-sig", newline="") as stream:
                expected_rows = list(csv.DictReader(stream))
            expected_event_types = {
                f"row:{index}": re.sub(r"\s+", "_", row["event_type"].strip().casefold())
                for index, row in enumerate(expected_rows, start=2)
            }
            event_correct = sum(
                row["event_type"] == expected_event_types.get(row["source_ref"])
                for row in records
            )
            event_accuracy = event_correct / len(records) if records else 0

            true_positive = false_positive = false_negative = 0
            for index, expected in enumerate(expected_rows, start=2):
                record = next(row for row in records if row["source_ref"] == f"row:{index}")
                content = record["content"]
                expected_entities = {("person", expected["person"].casefold())}
                for contact in contacts:
                    for kind, field in (("email", "email"), ("phone", "phone")):
                        value = contact[field]
                        if value.casefold() in content.casefold():
                            expected_entities.add((kind, value.casefold()))
                expected_entities.update(
                    ("transaction_id", value.casefold())
                    for value in re.findall(r"\bTX-\d+\b", content, re.IGNORECASE)
                )
                expected_entities.update(
                    ("case_reference", value.casefold())
                    for value in re.findall(r"\bQ-\d{5}\b", content, re.IGNORECASE)
                )
                expected_entities.update(
                    ("case_ref", value.casefold())
                    for value in re.findall(r"\bQ-\d{5,}\b", content, re.IGNORECASE)
                )
                expected_entities.update(
                    ("url", value.rstrip(".,;)").casefold())
                    for value in re.findall(r"https?://[^\s<>\"']+", content, re.IGNORECASE)
                )
                expected_entities.update(
                    ("device_id", value.casefold())
                    for value in re.findall(r"\bDEV-[A-Z0-9][A-Z0-9-]{1,}\b", content, re.IGNORECASE)
                )
                expected_entities.update(
                    ("ipv4", value)
                    for value in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", content)
                )
                predicted = {
                    pair for pair in _entity_set(record)
                    if pair[0] in {
                        "person", "email", "phone", "transaction_id", "case_reference",
                        "case_ref", "url", "device_id", "ipv4"
                    }
                }
                true_positive += len(expected_entities & predicted)
                false_positive += len(predicted - expected_entities)
                false_negative += len(expected_entities - predicted)
            entity_precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
            entity_recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
            entity_f1 = (
                2 * entity_precision * entity_recall / (entity_precision + entity_recall)
                if entity_precision + entity_recall else 0
            )

            timeline_rows = []
            for offset in range(0, len(records), 1000):
                timeline_rows.extend(get_timeline(1, limit=1000, offset=offset)["items"])
            timestamps = [
                row["timestamp_utc"] or row["timestamp"]
                for row in timeline_rows if row["timestamp"]
            ]
            timeline_ordering = timestamps == sorted(timestamps)
            summary = get_corpus_summary(1)
            corpus_counts_correct = (
                summary["total_evidence_files"] == 1
                and summary["total_records"] == len(expected_rows)
                and sum(item["count"] for item in summary["event_type_distribution"]) == len(expected_rows)
            )

            print(f"Dataset records: {len(expected_rows)}")
            print(f"Labelled queries: {len(queries)}")
            print("Retrieval comparison (each mode reports mean across the labelled queries):")
            for mode in ("fts5", "semantic", "hybrid"):
                scores = mode_scores[mode]
                if not scores["recalls"]:
                    reason = "not requested" if mode == "semantic" and not allow_semantic else "unavailable offline"
                    print(f"  {mode:8} Recall@5: N/A; MRR@5: N/A ({reason})")
                else:
                    recall = sum(scores["recalls"]) / len(scores["recalls"])
                    mrr = sum(scores["reciprocal_ranks"]) / len(scores["reciprocal_ranks"])
                    print(f"  {mode:8} Recall@5: {recall:.4f}; MRR@5: {mrr:.4f}")
            if not allow_semantic:
                print("Semantic-only evaluation was not requested; use --semantic for cached local inference.")
            elif not semantic_available:
                print("Semantic-only evaluation unavailable; no model/vector dependencies were loaded locally.")
            citation_accuracy = citation_correct / citation_total if citation_total else 0
            print(f"Citation correctness: {citation_correct}/{citation_total} ({citation_accuracy:.4f})")
            print(f"Event classification accuracy: {event_correct}/{len(records)} ({event_accuracy:.4f})")
            print(
                f"Timeline ordering correctness: {'passed' if timeline_ordering else 'failed'} "
                f"({len(timestamps)} timestamped records)"
            )
            print(
                f"Entity extraction precision/recall/F1: {entity_precision:.4f}/"
                f"{entity_recall:.4f}/{entity_f1:.4f}"
            )
            print(f"Corpus-summary numerical accuracy: {'passed' if corpus_counts_correct else 'failed'}")
            print(
                "These synthetic results support project evaluation and are not a general forensic benchmark."
            )
    finally:
        db.DB_PATH = old_db_path
        ingest.UPLOAD_DIR = old_upload_dir
        retrieval.FAISS_CACHE_DIR = old_cache_dir
        retrieval._semantic_rank = old_semantic_rank
        retrieval._model = old_model
        retrieval._index = old_index
        retrieval._index_ids = old_index_ids
        retrieval._index_fingerprint = old_index_fingerprint
        retrieval._chunk_metadata = old_chunk_metadata
        retrieval._semantic_error = old_semantic_error
        for key, value in offline_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--semantic",
        action="store_true",
        help="Evaluate semantic retrieval using cached local model weights only (offline)."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT / "data" / "sample" / "synthetic_events.csv",
        help="Path to the generated synthetic event CSV."
    )
    parser.add_argument(
        "--queries",
        type=Path,
        default=None,
        help="Optional JSON file containing labelled queries and expected record IDs or substrings."
    )
    args = parser.parse_args()
    contacts_path = ROOT / "data" / "sample" / "synthetic_contacts.json"
    evaluate(args.dataset, contacts_path, args.semantic, args.queries)


if __name__ == "__main__":
    main()
