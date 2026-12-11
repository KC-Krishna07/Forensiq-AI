import json
from collections import Counter, defaultdict
from datetime import date, datetime, timezone

import networkx as nx

from .db import connection
from .timestamps import parse_timestamp as _parse_timestamp


def _citation(row, limit=320):
    content = " ".join((row["content"] or "").split())
    return {
        "evidence_id": row["evidence_file_id"],
        "record_id": row["id"],
        "filename": row["filename"],
        "source_ref": row["source_ref"],
        "timestamp": row["timestamp"],
        "sha256": row["sha256"],
        "excerpt": content[:limit] + ("…" if len(content) > limit else "")
    }


def _unique_citations(groups, limit=40):
    unique = {}
    for group in groups:
        for citation in group:
            unique.setdefault(citation["record_id"], citation)
            if len(unique) >= limit:
                return list(unique.values())
    return list(unique.values())


def get_corpus_summary(case_id: int | None = None):
    case_id = 1 if case_id is None else case_id
    with connection() as conn:
        files = conn.execute(
            "SELECT e.id, e.filename, e.sha256, e.file_type, e.size_bytes, e.imported_at, "
            "e.extraction_status, e.extraction_error, COUNT(r.id) AS record_count "
            "FROM evidence_files e LEFT JOIN records r ON r.evidence_file_id=e.id "
            "WHERE e.case_id=? GROUP BY e.id ORDER BY e.id",
            (case_id,)
        ).fetchall()
        records = conn.execute(
            "SELECT r.id, r.evidence_file_id, r.source_ref, r.record_type, r.event_type, "
            "r.content, r.timestamp, r.timestamp_status, r.entities_json, e.filename, e.sha256 "
            "FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? ORDER BY r.id",
            (case_id,)
        ).fetchall()

    event_counts = Counter()
    event_examples = defaultdict(list)
    entity_counts = Counter()
    entity_examples = defaultdict(list)
    source_counts = {row["id"]: 0 for row in files}
    source_names = {row["id"]: row["filename"] for row in files}
    source_examples = defaultdict(list)
    source_citations = defaultdict(list)
    timestamp_examples = defaultdict(list)
    invalid_entity_metadata = 0
    citations = []
    dated_records = []
    for row in records:
        citation = _citation(row)
        category = row["event_type"] or "unknown"
        event_counts[category] += 1
        source_counts[row["evidence_file_id"]] += 1
        if len(source_examples[row["evidence_file_id"]]) < 3:
            source_examples[row["evidence_file_id"]].append(row["id"])
            source_citations[row["evidence_file_id"]].append(citation)
        parsed_timestamp = _parse_timestamp(row["timestamp"])
        if parsed_timestamp is None:
            timestamp_kind = "invalid" if row["timestamp"] else "missing"
            if len(timestamp_examples[timestamp_kind]) < 3:
                timestamp_examples[timestamp_kind].append(citation)
        else:
            dated_records.append((parsed_timestamp, row["timestamp"], citation))
        if len(event_examples[category]) < 3:
            event_examples[category].append(citation)
        try:
            entities = json.loads(row["entities_json"] or "[]")
        except json.JSONDecodeError:
            entities = []
            invalid_entity_metadata += 1
        if not isinstance(entities, list):
            entities = []
            invalid_entity_metadata += 1
        seen = set()
        for entity in entities:
            if not isinstance(entity, dict) or not entity.get("type") or not entity.get("value"):
                continue
            key = (str(entity["type"]), str(entity["value"]).casefold())
            if key not in seen:
                entity_counts[key] += 1
                seen.add(key)
                if len(entity_examples[key]) < 3:
                    entity_examples[key].append(citation)
        if len(citations) < 12:
            citations.append(citation)

    missing_timestamps = sum(
        1 for row in records if not row["timestamp"]
    )
    invalid_timestamps = sum(
        1 for row in records if row["timestamp"] and _parse_timestamp(row["timestamp"]) is None
    )
    parsed_timestamps = [item[0] for item in dated_records]
    has_aware = any(value.tzinfo is not None for value in parsed_timestamps)
    has_naive = any(value.tzinfo is None for value in parsed_timestamps)
    timezone_mixed = has_aware and has_naive
    aware_records = [item for item in dated_records if item[0].tzinfo is not None]
    naive_records = [item for item in dated_records if item[0].tzinfo is None]
    if has_aware and not timezone_mixed:
        ordered_records = sorted(aware_records, key=lambda item: item[0].astimezone(timezone.utc))
    elif has_naive and not timezone_mixed:
        ordered_records = sorted(naive_records, key=lambda item: item[0])
    else:
        ordered_records = []
    valid_timestamps = [item[1] for item in ordered_records]
    timestamp_range_citations = []
    if ordered_records:
        timestamp_range_citations = [ordered_records[0][2], ordered_records[-1][2]]
    elif timezone_mixed:
        for group in (aware_records, naive_records):
            ordered_group = sorted(
                group,
                key=lambda item: item[0].astimezone(timezone.utc) if item[0].tzinfo else item[0]
            )
            if ordered_group:
                timestamp_range_citations.extend([ordered_group[0][2], ordered_group[-1][2]])
    source_groups = [
        {
            "evidence_id": evidence_id,
            "filename": source_names[evidence_id],
            "record_count": count,
            "sample_record_ids": source_examples[evidence_id],
            "supporting_citations": source_citations[evidence_id]
        }
        for evidence_id, count in sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    event_distribution = [
        {
            "event_type": event_type,
            "count": count,
            "supporting_citations": event_examples[event_type]
        }
        for event_type, count in event_counts.most_common()
    ]
    top_entities = [
        {
            "type": kind,
            "value": value,
            "record_count": count,
            "supporting_citations": entity_examples[(kind, value)]
        }
        for (kind, value), count in entity_counts.most_common(10)
    ]
    extraction_failures = [
        {
            "evidence_id": row["id"],
            "filename": row["filename"],
            "status": row["extraction_status"],
            "error": row["extraction_error"],
            "sha256": row["sha256"]
        }
        for row in files if row["extraction_status"] != "success"
    ]
    date_range = {
        "start": valid_timestamps[0] if valid_timestamps and not timezone_mixed else None,
        "end": valid_timestamps[-1] if valid_timestamps and not timezone_mixed else None,
        "timezone_mixed": timezone_mixed
    }
    warnings = []
    if missing_timestamps:
        warnings.append(f"{missing_timestamps} record(s) have no extracted timestamp.")
    if invalid_timestamps:
        warnings.append(f"{invalid_timestamps} stored timestamp(s) could not be parsed.")
    if invalid_entity_metadata:
        warnings.append(f"{invalid_entity_metadata} record(s) contain invalid entity metadata.")
    if extraction_failures:
        warnings.append(f"{len(extraction_failures)} evidence file(s) could not be fully extracted.")
    if not records:
        warnings.append("No extracted records are available in this case.")

    categories = ", ".join(
        f"{item['event_type']}: {item['count']}" for item in event_distribution[:5]
    ) or "none"
    dates = (
        f"{date_range['start']} to {date_range['end']}"
        if date_range["start"] else
        "not comparable because the imported corpus has mixed timezone-aware and timezone-unqualified timestamps"
        if timezone_mixed else "not available"
    )
    supporting_citations = _unique_citations(
        [item["supporting_citations"] for item in event_distribution]
        + [item["supporting_citations"] for item in top_entities]
        + [source_citations[evidence_id] for evidence_id in source_counts]
        + [timestamp_examples["missing"], timestamp_examples["invalid"], timestamp_range_citations]
    )
    answer = (
        f"Corpus summary for this case: {len(files)} evidence file(s), {len(records)} extracted record(s), "
        f"and {len(entity_counts)} distinct normalized entity/entities. "
        f"Valid timestamp range: {dates}. Most frequent event categories: {categories}. "
        "Counts are deterministic aggregates over the complete case database; cited excerpts are traceable "
        "examples, not a substitute for reviewing every contributing record."
    )
    return {
        "total_evidence_files": len(files),
        "total_records": len(records),
        "distinct_entities": len(entity_counts),
        "event_type_distribution": event_distribution,
        "date_range": date_range,
        "top_entities": top_entities,
        "records_by_source": source_groups,
        "missing_timestamp_records": missing_timestamps,
        "invalid_timestamp_records": invalid_timestamps,
        "valid_timestamp_records": len(valid_timestamps),
        "timestamp_quality_examples": {
            "missing": timestamp_examples["missing"],
            "invalid": timestamp_examples["invalid"]
        },
        "timestamp_range_citations": _unique_citations([timestamp_range_citations]),
        "invalid_entity_metadata_records": invalid_entity_metadata,
        "extraction_failures": extraction_failures,
        "data_quality_warnings": warnings,
        "supporting_citations": supporting_citations or citations,
        "answer": answer
    }


def get_timeline(case_id: int | None = None, date_from=None, date_to=None, event_type=None,
                 evidence_id=None, include_undated=False, limit=200, offset=0,
                 q=None, record_type=None, start=None, end=None):
    case_id = 1 if case_id is None else case_id
    date_from = start if start is not None else date_from
    date_to = end if end is not None else date_to
    filters = ["e.case_id=?"]
    params = [case_id]
    if not include_undated:
        filters.append("r.timestamp IS NOT NULL")
    if event_type:
        filters.append("r.event_type=?")
        params.append(event_type)
    if evidence_id is not None:
        filters.append("e.id=?")
        params.append(evidence_id)
    if record_type:
        filters.append("r.record_type=?")
        params.append(record_type)
    if q:
        filters.append(
            "(instr(lower(r.content), lower(?)) > 0 "
            "OR instr(lower(e.filename), lower(?)) > 0 "
            "OR instr(lower(r.source_ref), lower(?)) > 0)"
        )
        params.extend((q, q, q))
    where = " AND ".join(filters)
    with connection() as conn:
        rows = conn.execute(
            "SELECT r.id, r.timestamp, r.timestamp_utc, r.timestamp_status, r.record_type, "
            "r.event_type, r.content, r.source_ref, "
            "e.id AS evidence_id, e.filename, e.sha256 FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id "
            f"WHERE {where} ORDER BY COALESCE(r.timestamp_utc, r.timestamp), r.id",
            params
        ).fetchall()
        event_types = conn.execute(
            "SELECT DISTINCT r.event_type FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? ORDER BY r.event_type",
            (case_id,)
        ).fetchall()
        record_types = conn.execute(
            "SELECT DISTINCT r.record_type FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? ORDER BY r.record_type",
            (case_id,)
        ).fetchall()
        sources = conn.execute(
            "SELECT id, filename FROM evidence_files WHERE case_id=? ORDER BY filename",
            (case_id,)
        ).fetchall()
        missing_timestamp_count = conn.execute(
            "SELECT COUNT(*) FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? AND (r.timestamp IS NULL OR r.timestamp_status!='valid')",
            (case_id,)
        ).fetchone()[0]
    rows = list(rows)
    start_boundary = date.fromisoformat(date_from) if date_from and len(date_from) == 10 else _parse_timestamp(date_from)
    end_boundary = date.fromisoformat(date_to) if date_to and len(date_to) == 10 else _parse_timestamp(date_to)
    range_warning = None

    def in_range(timestamp):
        nonlocal range_warning
        parsed_timestamp = _parse_timestamp(timestamp)
        if parsed_timestamp is None:
            return False
        for boundary, is_start in ((start_boundary, True), (end_boundary, False)):
            if boundary is None:
                continue
            if isinstance(boundary, date) and not isinstance(boundary, datetime):
                if is_start and parsed_timestamp.date() < boundary:
                    return False
                if not is_start and parsed_timestamp.date() > boundary:
                    return False
                continue
            if (parsed_timestamp.tzinfo is None) != (boundary.tzinfo is None):
                range_warning = (
                    "Some timestamps were omitted because their timezone information differs "
                    "from the requested timestamp boundary."
                )
                return False
            record_value = parsed_timestamp
            boundary_value = boundary
            if record_value.tzinfo is not None:
                record_value = record_value.astimezone(timezone.utc)
                boundary_value = boundary_value.astimezone(timezone.utc)
            if is_start and record_value < boundary_value:
                return False
            if not is_start and record_value > boundary_value:
                return False
        return True

    if start_boundary is not None or end_boundary is not None:
        rows = [
            row for row in rows
            if in_range(row["timestamp_utc"] or row["timestamp"])
        ]
    parsed = [
        _parse_timestamp(row["timestamp_utc"] or row["timestamp"])
        for row in rows
    ]
    has_aware = any(value is not None and value.tzinfo is not None for value in parsed)
    has_naive = any(value is not None and value.tzinfo is None for value in parsed)
    total = len(rows)
    page_rows = rows[offset:offset + limit]
    items = []
    for row in page_rows:
        parsed_timestamp = _parse_timestamp(row["timestamp"])
        timestamp_status = "valid" if parsed_timestamp is not None else (
            "invalid" if row["timestamp"] else "missing"
        )
        items.append({
            "record_id": row["id"],
            "timestamp": row["timestamp"],
            "timestamp_utc": row["timestamp_utc"],
            "timestamp_status": timestamp_status,
            "record_type": row["record_type"],
            "event_type": row["event_type"],
            "summary": " ".join(row["content"].split())[:240],
            "content": " ".join(row["content"].split())[:2000],
            "source_ref": row["source_ref"],
            "evidence_id": row["evidence_id"],
            "filename": row["filename"],
            "sha256": row["sha256"]
        })
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "missing_timestamp_count": missing_timestamp_count,
        "range_warning": range_warning,
        "order_warning": (
            "Timezone-aware and timezone-unqualified timestamps are ordered in separate groups; "
            "their absolute chronological relationship is unknown."
            if has_aware and has_naive else None
        ),
        "filters": {
            "event_types": [row["event_type"] for row in event_types],
            "record_types": [row["record_type"] for row in record_types],
            "sources": [dict(row) for row in sources]
        }
    }


def get_graph(case_id: int | None = None, entity_type=None, kind=None):
    case_id = 1 if case_id is None else case_id
    graph = nx.Graph()
    selected_kind = kind if kind is not None else entity_type
    available_kinds = set()
    with connection() as conn:
        rows = conn.execute(
            "SELECT r.id, r.source_ref, r.entities_json, e.id AS evidence_id, e.filename FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id WHERE e.case_id=? ORDER BY r.id",
            (case_id,)
        ).fetchall()
    for row in rows:
        try:
            entities = json.loads(row["entities_json"] or "[]")
        except json.JSONDecodeError:
            continue
        if not isinstance(entities, list):
            continue
        values = []
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            kind = str(entity.get("type", ""))
            value = str(entity.get("value", "")).strip()
            if not kind or not value:
                continue
            available_kinds.add(kind)
            if selected_kind and kind != selected_kind:
                continue
            key = f"{kind}:{value.casefold()}"
            source = {
                "record_id": row["id"],
                "evidence_id": row["evidence_id"],
                "filename": row["filename"],
                "source_ref": row["source_ref"]
            }
            if graph.has_node(key):
                node_sources = graph.nodes[key]["sources"]
            else:
                graph.add_node(key, label=value, kind=kind, sources=[])
                node_sources = graph.nodes[key]["sources"]
            if not any(item["record_id"] == source["record_id"] for item in node_sources):
                node_sources.append(source)
            values.append(key)
        values = list(dict.fromkeys(values))
        for index, left in enumerate(values):
            for right in values[index + 1:]:
                if left == right:
                    continue
                if graph.has_edge(left, right):
                    edge = graph[left][right]
                else:
                    graph.add_edge(
                        left,
                        right,
                        relationship_type="co-occurs in the same record",
                        record_id=row["id"],
                        evidence_id=row["evidence_id"],
                        weight=0,
                        sources=[],
                        supporting_record_ids=[],
                        supporting_evidence=[],
                        supporting_filenames=[]
                    )
                    edge = graph[left][right]
                source = {
                    "record_id": row["id"],
                    "evidence_id": row["evidence_id"],
                    "filename": row["filename"],
                    "source_ref": row["source_ref"]
                }
                if not any(item["record_id"] == source["record_id"] for item in edge["sources"]):
                    edge["weight"] += 1
                    edge["sources"].append(source)
                edge["supporting_record_ids"].append(row["id"])
                if row["evidence_id"] not in edge["supporting_evidence"]:
                    edge["supporting_evidence"].append(row["evidence_id"])
                if row["filename"] not in edge["supporting_filenames"]:
                    edge["supporting_filenames"].append(row["filename"])
    nodes = [{"id": node, **attrs} for node, attrs in graph.nodes(data=True)]
    edges = []
    for source, target, attrs in graph.edges(data=True):
        edges.append({
            "source": source,
            "target": target,
            **attrs,
            "occurrence_count": attrs["weight"]
        })
    return {
        "nodes": nodes,
        "edges": edges,
        "kinds": sorted(available_kinds),
        "note": "Edges indicate co-occurrence within the listed source records, not a verified real-world relationship."
    }


def get_dashboard(case_id: int | None = None):
    case_id = 1 if case_id is None else case_id
    with connection() as conn:
        files = conn.execute("SELECT COUNT(*) FROM evidence_files WHERE case_id=?", (case_id,)).fetchone()[0]
        records = conn.execute(
            "SELECT COUNT(*) FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id WHERE e.case_id=?",
            (case_id,)
        ).fetchone()[0]
        timeline = conn.execute(
            "SELECT COUNT(*) FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? AND r.timestamp_status='valid'",
            (case_id,)
        ).fetchone()[0]
        audit_count = conn.execute("SELECT COUNT(*) FROM audit_log WHERE case_id=?", (case_id,)).fetchone()[0]
        recent = conn.execute(
            "SELECT id, filename, sha256, imported_at, size_bytes FROM evidence_files "
            "WHERE case_id=? ORDER BY id DESC LIMIT 5",
            (case_id,)
        ).fetchall()
    return {
        "evidence_files": files, "records": records, "timestamped_records": timeline,
        "audit_events": audit_count, "recent_files": [dict(row) for row in recent]
    }
