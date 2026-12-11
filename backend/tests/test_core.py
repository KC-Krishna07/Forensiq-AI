import json
import importlib.util
import os
import sqlite3
import subprocess
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

import fitz
import pytest
from fastapi.testclient import TestClient

from forensiq import auth, db, ingest, main, rag, reports, retrieval
from forensiq.analysis import get_corpus_summary, get_graph, get_timeline
from forensiq.ingest import (
    extract_metadata,
    ingest_file,
    sha256_file,
    verify_evidence,
    verify_evidence_integrity,
)
from forensiq.parsers import EvidenceParseError, parse_file
from forensiq.rag import classify_query, investigate
from forensiq.timestamps import extract_timestamp, parse_timestamp


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSIQ_ALLOW_ANONYMOUS", "1")
    monkeypatch.setenv("FORENSIQ_ALLOW_TEST_EMAILS", "1")
    monkeypatch.setenv("FORENSIQ_DEV_SHOW_OTP", "1")
    for variable in (
        "FORENSIQ_SMTP_HOST",
        "FORENSIQ_SMTP_PORT",
        "FORENSIQ_SMTP_USER",
        "FORENSIQ_SMTP_PASS",
        "FORENSIQ_SMTP_FROM",
    ):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "forensiq.db")
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    monkeypatch.setattr(ingest, "UPLOAD_DIR", evidence_dir)
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    monkeypatch.setattr(reports, "REPORT_DIR", report_dir)
    monkeypatch.setattr(main, "REPORT_DIR", report_dir)
    cache_dir = tmp_path / "index" / "faiss"
    cache_dir.mkdir(parents=True)
    monkeypatch.setattr(retrieval, "FAISS_CACHE_DIR", cache_dir)
    monkeypatch.setattr(retrieval, "_model", None)
    monkeypatch.setattr(retrieval, "_index", None)
    monkeypatch.setattr(retrieval, "_index_ids", [])
    monkeypatch.setattr(retrieval, "_index_fingerprint", None)
    monkeypatch.setattr(retrieval, "_chunk_metadata", [])
    monkeypatch.setattr(retrieval, "_semantic_error", None)
    monkeypatch.setitem(sys.modules, "faiss", types.ModuleType("faiss"))

    def disable_embedding_model():
        raise RuntimeError("Embedding model disabled for isolated offline tests.")

    monkeypatch.setattr(retrieval, "_load_embedding_model", disable_embedding_model)
    db.init_db()
    return tmp_path


def test_postgres_connection_translates_placeholders_and_insert_ids(monkeypatch):
    assert db._translate_placeholders("SELECT '?' AS literal, ? AS value") == (
        "SELECT '?' AS literal, %s AS value"
    )
    executed = []
    connection_state = {"committed": False, "closed": False}

    class FakeError(Exception):
        pass

    class FakeIntegrityError(FakeError):
        pass

    class FakeCursor:
        description = [types.SimpleNamespace(name="id")]

        def __init__(self, value, row_factory):
            self.value = value
            self.row_factory = row_factory

        def fetchone(self):
            if self.value is None:
                return None
            value, self.value = self.value, None
            return self.row_factory(self)([value])

    class FakeRawConnection:
        def __init__(self, row_factory):
            self.row_factory = row_factory

        def execute(self, sql, params):
            executed.append((sql, params))
            value = 42 if "RETURNING id" in sql else 7
            return FakeCursor(value, self.row_factory)

        def commit(self):
            connection_state["committed"] = True

        def close(self):
            connection_state["closed"] = True

    psycopg_module = types.ModuleType("psycopg")
    psycopg_module.Error = FakeError
    psycopg_module.IntegrityError = FakeIntegrityError

    def connect(url, row_factory):
        assert url == "postgresql://user:pass@localhost/forensiq"
        return FakeRawConnection(row_factory)

    psycopg_module.connect = connect
    rows_module = types.ModuleType("psycopg.rows")
    rows_module.dict_row = lambda cursor: (
        lambda values: dict(zip((column.name for column in cursor.description), values))
    )
    monkeypatch.setitem(sys.modules, "psycopg", psycopg_module)
    monkeypatch.setitem(sys.modules, "psycopg.rows", rows_module)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@localhost/forensiq")
    monkeypatch.setenv("FORENSIQ_DATABASE_URL", "postgresql://ignored/forensiq")

    with db.connection() as conn:
        selected = conn.execute("SELECT id FROM cases WHERE id=?", (7,)).fetchone()
        inserted = conn.execute("INSERT INTO cases(name) VALUES (?)", ("case",))
        assert selected["id"] == 7
        assert selected[0] == 7
        assert inserted.lastrowid == 42

    assert executed == [
        ("SELECT id FROM cases WHERE id=%s", (7,)),
        ("INSERT INTO cases(name) VALUES (%s) RETURNING id", ("case",)),
    ]
    assert connection_state == {"committed": True, "closed": True}


def test_postgres_schema_replaces_sqlite_only_ddl():
    schema = db._postgres_schema()

    assert "CREATE VIRTUAL TABLE" not in schema
    assert "AUTOINCREMENT" not in schema
    assert "SERIAL PRIMARY KEY" in schema
    assert "BIGSERIAL PRIMARY KEY" not in schema
    assert "BIGINT" not in schema
    assert "case_id INTEGER NOT NULL" in schema


def test_postgres_keyword_search_uses_parameterized_text_search(monkeypatch):
    executed = []
    records = [{
        "id": 4,
        "evidence_file_id": 2,
        "content": "needle phrase appears in evidence",
    }]

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, query, params):
            executed.append((query, params))
            return self

        def fetchall(self):
            return [{"id": 4, "score": 0.75}]

    monkeypatch.setattr(retrieval, "_all_records", lambda _case_id: records)
    monkeypatch.setattr(retrieval, "_semantic_rank", lambda *_args: [])
    monkeypatch.setattr(retrieval, "is_postgres", lambda: True)
    monkeypatch.setattr(retrieval, "connection", FakeConnection)

    results = retrieval.hybrid_search("needle phrase", top_k=2, case_id=3)

    assert len(results) == 1
    query, params = executed[0]
    assert "to_tsvector" in query
    assert "plainto_tsquery" in query
    assert "ILIKE ?" in query
    assert "::DOUBLE PRECISION" in query
    assert params == (
        "needle phrase",
        "needle phrase",
        "%needle phrase%",
        "%needle phrase%",
        "%needle phrase%",
        3,
        8,
    )


def register_verified(client, *, full_name, email, password):
    registration = client.post("/api/auth/register", json={
        "full_name": full_name,
        "email": email,
        "password": password,
    })
    assert registration.status_code == 201
    data = registration.json()
    verification = client.post("/api/auth/verify-email", json={
        "email": data["email"],
        "code": data["dev_verification_code"],
    })
    assert verification.status_code == 200
    return data, verification.json()


def test_extract_metadata_validates_timestamps_and_extracts_supported_entities():
    timestamp, entities = extract_metadata(
        "person: Maya Rao; sender: Arjun Sen; email MAYA@example.test; "
        "transaction TX-001234; case reference Q-50001; date 2025-01-02T13:45:00Z"
    )
    assert timestamp == "2025-01-02T13:45:00Z"
    assert {item["type"] for item in entities} >= {
        "email", "transaction_id", "case_reference", "person"
    }
    assert {"type": "email", "value": "maya@example.test"} in entities
    invalid_value = "2025-02-31 13:45:00"
    assert extract_metadata(f"timestamp: {invalid_value}")[0] == invalid_value
    assert extract_timestamp(f"timestamp: {invalid_value}")[1] == "invalid"


def test_timestamp_formats_entity_expansion_and_utc_storage(workspace, tmp_path):
    examples = (
        "2025-01-01T08:00:00.123+05:30",
        "2025-01-01 08:00:00Z",
        "31/01/2025 08:00:00",
        "2025-01-01",
    )
    for value in examples:
        extracted, status = extract_timestamp(f"event at {value}")
        assert extracted == value
        assert status == "valid"
        assert parse_timestamp(extracted) is not None
    am_pm_value, am_pm_status = extract_timestamp("event at 01/02/2025 8:00 PM")
    assert am_pm_status == "valid"
    assert parse_timestamp(am_pm_value).hour == 20

    content = (
        "2025-01-01T08:00:00+05:30 transaction TX-000000 "
        "case reference Q-00000 case CASE-AB123 device DEV-00 address 192.168.1.5 "
        "software version 1.2.3.4"
    )
    timestamp, entities = extract_metadata(content)
    assert timestamp == "2025-01-01T08:00:00+05:30"
    values_by_type = {}
    for entity in entities:
        values_by_type.setdefault(entity["type"], set()).add(entity["value"])
    assert "TX-000000" in values_by_type["transaction_id"]
    assert "Q-00000" in values_by_type["case_ref"]
    assert "CASE-AB123" in values_by_type["case_ref"]
    assert "DEV-00" in values_by_type["device_id"]
    assert "192.168.1.5" in values_by_type["ipv4"]
    assert "1.2.3.4" not in values_by_type.get("ipv4", set())

    source = tmp_path / "utc-evidence.txt"
    source.write_text(content, encoding="utf-8")
    imported = ingest_file(source)
    with db.connection() as conn:
        row = conn.execute(
            "SELECT timestamp, timestamp_utc, timestamp_status FROM records "
            "WHERE evidence_file_id=?",
            (imported["id"],)
        ).fetchone()
    assert row["timestamp"] == "2025-01-01T08:00:00+05:30"
    assert row["timestamp_utc"] == "2025-01-01T02:30:00+00:00"
    assert row["timestamp_status"] == "valid"


def test_all_supported_parsers_preserve_source_references(tmp_path):
    txt = tmp_path / "note.txt"
    txt.write_text("A note", encoding="utf-8")
    assert parse_file(txt)[0]["source_ref"] == "line:1"

    csv_path = tmp_path / "events.csv"
    csv_path.write_text("time,event_type\n2025-01-01 10:00:00,login\n", encoding="utf-8")
    csv_rows = parse_file(csv_path)
    assert csv_rows[0]["source_ref"] == "row:2"
    assert csv_rows[0]["event_type"] == "login"

    json_path = tmp_path / "events.json"
    json_path.write_text('[{"event_type":"call","id":1}]', encoding="utf-8")
    assert parse_file(json_path)[0]["event_type"] == "call"

    xml_path = tmp_path / "events.xml"
    xml_path.write_text("<root><event>login</event></root>", encoding="utf-8")
    assert parse_file(xml_path)[0]["source_ref"].startswith("element:")

    html_path = tmp_path / "events.html"
    html_path.write_text("<html><body>visited page</body></html>", encoding="utf-8")
    assert "visited page" in parse_file(html_path)[0]["content"]

    sqlite_path = tmp_path / "export.sqlite"
    with sqlite3.connect(sqlite_path) as conn:
        conn.execute("CREATE TABLE events (id INTEGER, event TEXT)")
        conn.execute("INSERT INTO events VALUES (1, 'login')")
    assert parse_file(sqlite_path)[0]["source_ref"] == "table:events/row:1"

    pdf_path = tmp_path / "event.pdf"
    document = fitz.open()
    page = document.new_page()
    page.insert_text((72, 72), "PDF event")
    document.save(pdf_path)
    document.close()
    assert parse_file(pdf_path)[0]["source_ref"] == "page:1"


def test_multiformat_ingestion_preserves_upload_name_and_sha256(workspace, tmp_path):
    examples = []

    csv_path = tmp_path / "event.csv"
    csv_path.write_text("event_type,details\nlogin,unique CSV record\n", encoding="utf-8")
    examples.append(csv_path)

    json_path = tmp_path / "event.json"
    json_path.write_text('[{"event":"login","details":"unique JSON record"}]', encoding="utf-8")
    examples.append(json_path)

    xml_path = tmp_path / "event.xml"
    xml_path.write_text("<root><event>unique XML record</event></root>", encoding="utf-8")
    examples.append(xml_path)

    html_path = tmp_path / "event.html"
    html_path.write_text("<html><body>unique HTML record</body></html>", encoding="utf-8")
    examples.append(html_path)

    text_path = tmp_path / "event.txt"
    text_path.write_text("unique TXT record", encoding="utf-8")
    examples.append(text_path)

    sqlite_path = tmp_path / "event.sqlite"
    with sqlite3.connect(sqlite_path) as conn:
        conn.execute("CREATE TABLE events (id INTEGER, event TEXT)")
        conn.execute("INSERT INTO events VALUES (1, 'unique SQLite record')")
    examples.append(sqlite_path)

    for source in examples:
        original_filename = f"uploaded-{source.name}"
        result = ingest_file(source, original_filename=original_filename)
        assert result["filename"] == original_filename
        assert result["sha256"] == sha256_file(source)
        assert result["records_imported"] > 0
        with db.connection() as conn:
            row = conn.execute(
                "SELECT filename, sha256, stored_path FROM evidence_files WHERE id=?",
                (result["id"],)
            ).fetchone()
        assert row["filename"] == original_filename
        assert row["sha256"] == sha256_file(source)
        assert Path(row["stored_path"]).is_file()


def test_expanded_entities_and_graph_sources_include_provenance(workspace, tmp_path):
    content = (
        "email maya@example.test URL https://portal.example.test/login "
        "phone +1 (555) 123-4567 case Q-12345 transaction TX-000123 "
        "device DEV-01 address 192.168.10.20"
    )
    _timestamp, entities = extract_metadata(content)
    entity_types = {item["type"] for item in entities}
    assert {
        "email", "url", "phone", "case_ref", "transaction_id", "device_id", "ipv4"
    } <= entity_types

    source = tmp_path / "all-entities.txt"
    source.write_text(content, encoding="utf-8")
    imported = ingest_file(source, original_filename="uploaded-entities.txt")
    graph = get_graph(case_id=1)
    email_node = next(node for node in graph["nodes"] if node["label"] == "maya@example.test")
    assert email_node["sources"][0]["filename"] == "uploaded-entities.txt"
    supporting_edges = [
        edge for edge in graph["edges"]
        if email_node["id"] in {edge["source"], edge["target"]}
    ]
    assert supporting_edges
    assert all(
        any(
            source["record_id"] > 0
            and source["evidence_id"] == imported["id"]
            and source["filename"] == "uploaded-entities.txt"
            and source["source_ref"] == "line:1"
            for source in edge["sources"]
        )
        for edge in supporting_edges
    )


def test_labelled_retrieval_evaluation_query_schema(tmp_path):
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "evaluate_retrieval.py"
    spec = importlib.util.spec_from_file_location("evaluate_retrieval", script_path)
    assert spec and spec.loader
    evaluation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evaluation)

    queries_path = tmp_path / "queries.json"
    queries_path.write_text(json.dumps({
        "queries": [{
            "label": "Known record",
            "query": "DEV-01",
            "expected_record_ids": [12],
            "expected_substrings": ["DEV-01"],
            "case_id": 2
        }]
    }), encoding="utf-8")
    queries = evaluation._load_queries(queries_path)
    assert queries[0]["case_id"] == 2
    assert queries[0]["expected_record_ids"] == [12]
    assert evaluation._ranking_metrics(
        [{"id": 10}, {"id": 12}, {"id": 14}],
        {12, 14}
    ) == (1.0, 0.5)

    queries_path.write_text(json.dumps([{
        "label": "Missing labels",
        "query": "DEV-01"
    }]), encoding="utf-8")
    with pytest.raises(ValueError, match="expected_record_ids or expected_substrings"):
        evaluation._load_queries(queries_path)


def test_parser_reports_malformed_inputs_without_leaking_paths(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(EvidenceParseError, match="Unable to extract .json evidence"):
        parse_file(path)


def test_sha256(tmp_path):
    path = tmp_path / "x.txt"
    path.write_text("evidence", encoding="utf-8")
    assert len(sha256_file(path)) == 64


def test_existing_single_workspace_database_migrates_additively(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy.db"
    with sqlite3.connect(database_path) as conn:
        conn.executescript(
            "CREATE TABLE cases (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
            "description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
            "INSERT INTO cases VALUES (1, 'Default Investigation', 'legacy case', '2025-01-01', '2025-01-01');"
            "CREATE TABLE evidence_files (id INTEGER PRIMARY KEY, filename TEXT NOT NULL, "
            "stored_path TEXT NOT NULL, sha256 TEXT NOT NULL, file_type TEXT NOT NULL, "
            "size_bytes INTEGER NOT NULL, imported_at TEXT NOT NULL);"
            "CREATE TABLE records (id INTEGER PRIMARY KEY, evidence_file_id INTEGER NOT NULL, "
            "source_ref TEXT NOT NULL, record_type TEXT NOT NULL, content TEXT NOT NULL, "
            "timestamp TEXT, entities_json TEXT NOT NULL DEFAULT '[]');"
            "CREATE VIRTUAL TABLE records_fts USING fts5(content, record_type, filename UNINDEXED, record_id UNINDEXED);"
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL);"
            "INSERT INTO evidence_files VALUES (7, 'legacy.txt', 'legacy.txt', 'digest', '.txt', 4, '2025-01-01');"
            "INSERT INTO records VALUES (9, 7, 'line:1', 'text', 'legacy evidence', NULL, '[]');"
            "INSERT INTO records_fts VALUES ('legacy evidence', 'text', 'legacy.txt', '9');"
            "INSERT INTO audit_log VALUES (2, 'old_action', 'kept', '2025-01-01');"
        )
    monkeypatch.setattr(db, "DB_PATH", database_path)

    db.init_db()

    with db.connection() as conn:
        evidence = conn.execute("SELECT id, case_id FROM evidence_files").fetchone()
        record = conn.execute("SELECT id, event_type, timestamp_status FROM records").fetchone()
        audit_event = conn.execute("SELECT case_id, details FROM audit_log").fetchone()
        fts_count = conn.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]
        record_columns = {row["name"] for row in conn.execute("PRAGMA table_info(records)")}
        case_columns = {row["name"] for row in conn.execute("PRAGMA table_info(cases)")}
        audit_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_log)")}
        case = conn.execute(
            "SELECT case_number, status FROM cases WHERE id=1"
        ).fetchone()
    assert dict(evidence) == {"id": 7, "case_id": 1}
    assert dict(record) == {"id": 9, "event_type": "unknown", "timestamp_status": "missing"}
    assert dict(audit_event) == {"case_id": 1, "details": "kept"}
    assert dict(case) == {"case_number": "CASE-DEFAULT", "status": "open"}
    assert fts_count == 1
    assert "timestamp_utc" in record_columns
    assert "user_id" in case_columns
    assert {"user_id", "user_email"} <= audit_columns
    with db.connection() as conn:
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='investigation_history'"
        ).fetchone()


def test_ingestion_deduplicates_per_case_and_keeps_source_name(workspace, tmp_path):
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO cases(name, description, created_at, updated_at) VALUES (?, ?, ?, ?)",
            ("Second Case", "", "2025-01-01", "2025-01-01")
        )
    source = tmp_path / "upload.txt"
    source.write_text("message from person: Maya Rao at maya@example.test", encoding="utf-8")
    first = ingest_file(source, filename="original-evidence.txt", case_id=1)
    duplicate = ingest_file(source, filename="second-name.txt", case_id=1)
    other_case = ingest_file(source, filename="other-case.txt", case_id=2)

    assert first["filename"] == "original-evidence.txt"
    assert first["extraction_status"] == "success"
    assert duplicate["duplicate"] is True
    assert duplicate["id"] == first["id"]
    assert other_case["duplicate"] is False
    assert other_case["id"] != first["id"]
    with db.connection() as conn:
        evidence = conn.execute("SELECT COUNT(*) FROM evidence_files").fetchone()[0]
        records = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        fts = conn.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]
    assert evidence == 2
    assert records == 2
    assert fts == 2
    assert verify_evidence(first["id"], 1)["status"] == "match"
    integrity = verify_evidence_integrity(first["id"])
    assert integrity["filename"] == "original-evidence.txt"
    assert integrity["file_exists"] is True
    assert integrity["matches"] is True
    with db.connection() as conn:
        stored_path = conn.execute(
            "SELECT stored_path FROM evidence_files WHERE id=?",
            (first["id"],)
        ).fetchone()["stored_path"]
    Path(stored_path).write_text("changed after ingest", encoding="utf-8")
    assert verify_evidence(first["id"], 1)["status"] == "mismatch"
    tampered = verify_evidence_integrity(first["id"])
    assert tampered["file_exists"] is True
    assert tampered["matches"] is False
    assert tampered["actual_sha256"] != tampered["expected_sha256"]
    missing_path = Path(stored_path)
    missing_path.unlink()
    missing = verify_evidence_integrity(first["id"])
    assert missing["file_exists"] is False
    assert missing["actual_sha256"] is None
    assert missing["matches"] is False


def test_corpus_summary_is_case_scoped_and_aggregates_all_records(workspace, tmp_path):
    source = tmp_path / "events.csv"
    source.write_text(
        "timestamp,event_type,person,details\n"
        "2025-01-01T10:00:00,message,Maya Rao,Sent email to maya@example.test\n"
        "2025-01-02T10:00:00,transaction,Arjun Sen,TX-000001 amount INR 250\n"
        "2025-02-31 10:00:00,login,Nina Das,login event\n",
        encoding="utf-8"
    )
    ingest_file(source, filename="events.csv", case_id=1)
    summary = get_corpus_summary(1)
    other_case = get_corpus_summary(2)

    assert summary["total_evidence_files"] == 1
    assert summary["total_records"] == 3
    assert summary["invalid_timestamp_records"] == 1
    assert {item["event_type"]: item["count"] for item in summary["event_type_distribution"]} == {
        "message": 1, "transaction": 1, "login": 1
    }
    assert summary["records_by_source"][0]["filename"] == "events.csv"
    assert all(item["supporting_citations"] for item in summary["event_type_distribution"])
    assert other_case["total_records"] == 0


def test_query_classification_and_corpus_summary_finding(workspace, tmp_path, monkeypatch):
    assert classify_query("Summarize all imported evidence") == "corpus_summary"
    assert classify_query("How many transaction event types are present?") == "event_type_analysis"
    assert classify_query("Show the timeline between 2025-01-01 and 2025-01-03") == "timeline_question"
    assert classify_query("Which entities are present?") == "entity_discovery"

    source = tmp_path / "events.csv"
    source.write_text("event_type,details\nmessage,first record\ntransaction,second record\n", encoding="utf-8")
    ingest_file(source, case_id=1)
    monkeypatch.setattr(retrieval, "_semantic_rank", lambda query, records, top_k: [])
    result = investigate("Summarize all imported evidence", top_k=1, case_id=1)
    assert result["analysis"]["total_records"] == 2
    assert "2 extracted record(s)" in result["answer"]
    assert result["citations"]
    with db.connection() as conn:
        saved = conn.execute("SELECT COUNT(*) FROM investigation_findings WHERE case_id=1").fetchone()[0]
        audit_details = conn.execute("SELECT details FROM audit_log WHERE action='investigation_query'").fetchone()[0]
    assert saved == 1
    assert "question_sha256=" in audit_details
    assert "Summarize all imported evidence" not in audit_details


def test_keyword_fallback_timeline_pagination_and_graph_provenance(workspace, tmp_path, monkeypatch):
    source = tmp_path / "events.csv"
    source.write_text(
        "timestamp,event_type,person,sender,recipient,details\n"
        "2025-01-01T10:00:00,message,Maya Rao,Arjun Sen,Nina Das,shared reference REF-001\n"
        "2025-01-02T10:00:00,message,Maya Rao,Arjun Sen,Nina Das,shared reference REF-002\n",
        encoding="utf-8"
    )
    ingest_file(source, filename="relationships.csv", case_id=1)
    undated_source = tmp_path / "undated.txt"
    undated_source.write_text("An undated note", encoding="utf-8")
    ingest_file(undated_source, case_id=1)
    monkeypatch.setattr(retrieval, "_semantic_rank", lambda query, records, top_k: [])

    results = retrieval.hybrid_search("shared reference", 5, case_id=1)
    timeline = get_timeline(case_id=1, limit=1, offset=1)
    filtered_timeline = get_timeline(case_id=1, event_type="message", date_from="2025-01-02", limit=10)
    timezone_filtered = get_timeline(
        case_id=1, date_from="2025-01-02T00:00:00+00:00", limit=10
    )
    query_filtered = get_timeline(
        case_id=1, q="REF-002", record_type="csv_record",
        start="2025-01-02T00:00:00+00:00", end="2025-01-02T23:59:59+00:00"
    )
    graph = get_graph(case_id=1)
    person_graph = get_graph(case_id=1, kind="person")

    assert results and len(results) == 2
    assert timeline["total"] == 2
    assert timeline["missing_timestamp_count"] == 1
    assert len(timeline["items"]) == 1
    assert timeline["items"][0]["timestamp_status"] == "valid"
    assert timeline["items"][0]["timestamp_utc"] == "2025-01-02T10:00:00+00:00"
    assert filtered_timeline["total"] == 1
    assert timezone_filtered["total"] == 1
    assert timezone_filtered["range_warning"] is None
    assert query_filtered["total"] == 1
    assert query_filtered["items"][0]["source_ref"] == "row:3"
    assert graph["edges"]
    strongest = max(graph["edges"], key=lambda edge: edge["occurrence_count"])
    assert strongest["occurrence_count"] == 2
    assert strongest["weight"] == 2
    assert len(strongest["supporting_record_ids"]) == 2
    assert len(strongest["sources"]) == 2
    assert all({"record_id", "evidence_id", "filename", "source_ref"} <= set(source)
               for source in strongest["sources"])
    assert person_graph["nodes"]
    assert all(node["kind"] == "person" for node in person_graph["nodes"])


def test_timeline_and_graph_endpoints_accept_new_filters(workspace, tmp_path):
    source = tmp_path / "filtered.csv"
    source.write_text(
        "timestamp,event_type,device,details\n"
        "2025-03-01T10:00:00+02:00,access,DEV-01,needle record\n",
        encoding="utf-8"
    )
    imported = ingest_file(source, original_filename="filtered.csv")

    client = TestClient(main.app)
    with client:
        timeline_response = client.get(
            "/api/timeline",
            params={
                "case_id": 1,
                "q": "needle",
                "record_type": "csv_record",
                "evidence_id": imported["id"],
                "start": "2025-03-01T08:00:00+00:00",
                "end": "2025-03-01T08:00:00+00:00"
            }
        )
        graph_response = client.get("/api/graph?case_id=1&kind=device_id")

    assert timeline_response.status_code == 200
    timeline_result = timeline_response.json()
    assert timeline_result["total"] == 1
    assert timeline_result["items"][0]["timestamp_utc"] == "2025-03-01T08:00:00+00:00"
    assert timeline_result["missing_timestamp_count"] == 0
    assert graph_response.status_code == 200
    graph_result = graph_response.json()
    assert [node["kind"] for node in graph_result["nodes"]] == ["device_id"]
    assert graph_result["nodes"][0]["sources"][0]["filename"] == "filtered.csv"


def test_rrf_deduplicates_keyword_and_semantic_results_and_scopes_cases(workspace, tmp_path, monkeypatch):
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO cases(name, description, created_at, updated_at) VALUES (?, ?, ?, ?)",
            ("Second Case", "", "2025-01-01", "2025-01-01")
        )
    first_source = tmp_path / "first.txt"
    first_source.write_text("needle evidence in first case", encoding="utf-8")
    second_source = tmp_path / "second.txt"
    second_source.write_text("needle evidence in second case", encoding="utf-8")
    semantic_source = tmp_path / "semantic.txt"
    semantic_source.write_text("separate semantic evidence", encoding="utf-8")
    ingest_file(first_source, case_id=1)
    ingest_file(second_source, case_id=2)
    ingest_file(semantic_source, case_id=1)
    case_one = retrieval._all_records(1)
    monkeypatch.setattr(
        retrieval,
        "_semantic_rank",
        lambda query, records, top_k: [(records[0], 0.8), (records[1], 0.7)]
    )

    results = retrieval.hybrid_search("needle", 5, case_id=1)
    monkeypatch.setattr(retrieval, "_semantic_rank", lambda query, records, top_k: [])
    isolated = retrieval.hybrid_search("second", 5, case_id=1)

    assert len({record["id"] for record in results}) == len(results)
    assert len(results) == 2
    assert results[0]["id"] == case_one[0]["id"]
    assert results[1]["id"] == case_one[1]["id"]
    assert isolated == []


def test_semantic_chunk_index_persists_and_deduplicates_record_hits(tmp_path, monkeypatch):
    import numpy as np

    cache_dir = tmp_path / "faiss-cache"
    cache_dir.mkdir()
    monkeypatch.setattr(retrieval, "FAISS_CACHE_DIR", cache_dir)
    monkeypatch.setattr(retrieval, "FAISS_INDEX_FILENAME", "test.faiss")
    monkeypatch.setattr(retrieval, "FAISS_METADATA_FILENAME", "test_chunks.json")
    monkeypatch.setattr(retrieval, "CHUNK_SIZE", 8)
    monkeypatch.setattr(retrieval, "CHUNK_OVERLAP", 3)
    monkeypatch.setattr(retrieval, "_index", None)
    monkeypatch.setattr(retrieval, "_index_ids", [])
    monkeypatch.setattr(retrieval, "_index_fingerprint", None)
    monkeypatch.setattr(retrieval, "_chunk_metadata", [])
    monkeypatch.setattr(retrieval, "_semantic_error", None)

    class FakeIndex:
        def __init__(self, dimension):
            self.dimension = dimension
            self.vectors = np.empty((0, dimension), dtype="float32")

        @property
        def ntotal(self):
            return len(self.vectors)

        def add(self, vectors):
            self.vectors = np.asarray(vectors, dtype="float32")

        def search(self, query_vectors, count):
            scores = self.vectors @ np.asarray(query_vectors, dtype="float32")[0]
            indices = np.argsort(-scores, kind="stable")[:count]
            return np.asarray([scores[indices]]), np.asarray([indices])

    fake_faiss = types.ModuleType("faiss")
    fake_faiss.IndexFlatIP = FakeIndex

    def write_index(index, path):
        Path(path).write_text(json.dumps(index.vectors.tolist()), encoding="utf-8")

    def read_index(path):
        vectors = np.asarray(json.loads(Path(path).read_text(encoding="utf-8")), dtype="float32")
        index = FakeIndex(vectors.shape[1])
        index.add(vectors)
        return index

    fake_faiss.write_index = write_index
    fake_faiss.read_index = read_index
    monkeypatch.setitem(sys.modules, "faiss", fake_faiss)

    class FakeModel:
        def __init__(self):
            self.calls = []

        def encode(self, texts, **_kwargs):
            self.calls.append(list(texts))
            return np.asarray([[1.0, 0.0] for _ in texts], dtype="float32")

    model = FakeModel()
    monkeypatch.setattr(retrieval, "_load_embedding_model", lambda: model)
    records = [
        {"id": 11, "content": "abcdefghijklmnopqrst"},
        {"id": 12, "content": "uvwxyzabcdefghijklmno"}
    ]
    assert retrieval._records_fingerprint(
        [{**records[0], "case_id": 1}]
    ) != retrieval._records_fingerprint(
        [{**records[0], "case_id": 2}]
    )

    first = retrieval._semantic_rank("question", records, 2)
    assert [record["id"] for record, _score in first] == [11, 12]
    assert first[0][0]["matched_excerpt"] == "abcdefgh"
    assert first[0][0]["matched_chunk"] == {
        "chunk_index": 0, "char_start": 0, "char_end": 8
    }
    assert len(model.calls[0]) == 8

    metadata_path = retrieval._cache_metadata_path(retrieval._records_fingerprint(records))
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert metadata["record_ids"] == [11, 12]
    assert metadata["chunks"][1] == {
        "record_id": 11, "chunk_index": 1, "char_start": 5, "char_end": 13
    }
    assert (cache_dir / metadata["index_filename"]).is_file()

    retrieval._semantic_rank("question", records, 2)
    assert len(model.calls) == 3
    monkeypatch.setattr(retrieval, "_index", None)
    monkeypatch.setattr(retrieval, "_index_fingerprint", None)
    monkeypatch.setattr(retrieval, "_chunk_metadata", [])
    retrieval._semantic_rank("question", records, 2)
    assert len(model.calls) == 4
    assert len(model.calls[-1]) == 1

    changed_records = [{**records[0], "content": records[0]["content"] + "!"}, records[1]]
    retrieval._semantic_rank("question", changed_records, 2)
    assert len(model.calls) == 6
    monkeypatch.setattr(retrieval, "EMBEDDING_MODEL", "fake-updated-model")
    retrieval._semantic_rank("question", changed_records, 2)
    assert len(model.calls) == 8


def test_long_record_chunks_keep_overlapping_character_spans(monkeypatch):
    monkeypatch.setattr(retrieval, "CHUNK_SIZE", 1000)
    monkeypatch.setattr(retrieval, "CHUNK_OVERLAP", 150)
    content = "long-evidence " * 400
    chunks, texts = retrieval._chunk_records([{"id": 31, "content": content}])

    assert len(chunks) > 5
    assert chunks[0]["char_start"] == 0
    assert chunks[-1]["char_end"] == len(content)
    assert all(len(text) == chunk["char_end"] - chunk["char_start"]
               for chunk, text in zip(chunks, texts))
    assert all(
        following["char_start"] == current["char_end"] - 150
        for current, following in zip(chunks, chunks[1:])
    )


def test_optional_ollama_unavailable_keeps_evidence_only_mode(workspace, tmp_path, monkeypatch):
    source = tmp_path / "records.txt"
    source.write_text("contact maya@example.test about case reference Q-10001", encoding="utf-8")
    ingest_file(source, case_id=1)
    monkeypatch.setattr(retrieval, "_semantic_rank", lambda query, records, top_k: [])
    monkeypatch.setattr(
        "forensiq.rag.ollama_status",
        lambda: {
            "service": "unavailable",
            "model": "llama3.2:1b",
            "model_available": False,
            "status": "unavailable"
        }
    )

    result = investigate("Find case reference Q-10001", use_ollama=True, case_id=1)

    assert result["mode"] == "evidence_only"
    assert result["grounding_status"] == "ollama_fallback"
    assert result["cited_record_ids"] == [result["citations"][0]["record_id"]]
    assert result["ollama_status"]["status"] == "unavailable"
    assert result["citations"][0]["record_id"] > 0


def test_ollama_grounding_requires_retrieved_record_citations(workspace, monkeypatch):
    hit = {
        "id": 77,
        "evidence_file_id": 4,
        "filename": "device-log.txt",
        "source_ref": "line:2",
        "timestamp": "2025-01-01T10:00:00",
        "sha256": "digest",
        "content": "Device DEV-01 recorded an account login."
    }
    monkeypatch.setattr(rag, "hybrid_search", lambda *_args: [hit])
    monkeypatch.setattr(
        rag,
        "ollama_status",
        lambda: {
            "service": "available",
            "model": "local-test",
            "model_available": True,
            "status": "available"
        }
    )
    prompts = []

    class FakeResponse:
        def __init__(self, answer):
            self.answer = answer

        def raise_for_status(self):
            return None

        def json(self):
            return {"response": self.answer}

    import requests
    monkeypatch.setattr(
        requests,
        "post",
        lambda _url, json, timeout: (
            prompts.append(json["prompt"]) or FakeResponse("A login was recorded [Record #77].")
        )
    )

    grounded = investigate("Describe the device login", use_ollama=True, case_id=1)
    assert grounded["mode"] == "ollama_grounded"
    assert grounded["grounding_status"] == "ollama_grounded"
    assert grounded["cited_record_ids"] == [77]
    assert grounded["citations"][0] == {
        "evidence_id": 4,
        "record_id": 77,
        "filename": "device-log.txt",
        "source_ref": "line:2",
        "timestamp": "2025-01-01T10:00:00",
        "sha256": "digest",
        "excerpt": "Device DEV-01 recorded an account login."
    }
    assert "Cite every factual claim with [Record #ID]" in prompts[0]
    assert "state that explicitly" in prompts[0]
    assert "Do not infer guilt, intent, identity" in prompts[0]

    monkeypatch.setattr(
        requests,
        "post",
        lambda *_args, **_kwargs: FakeResponse("A login was recorded [Record #999].")
    )
    fallback = investigate("Describe the device login", use_ollama=True, case_id=1)
    assert fallback["mode"] == "evidence_only"
    assert fallback["grounding_status"] == "ollama_fallback"
    assert fallback["cited_record_ids"] == [77]


def test_failed_extraction_cleans_up_new_file_and_report_is_case_scoped(workspace, tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="Unable to extract .json evidence"):
        ingest_file(broken, filename="broken-export.json", case_id=1)
    with db.connection() as conn:
        evidence_count = conn.execute("SELECT COUNT(*) FROM evidence_files").fetchone()[0]
    assert evidence_count == 0
    assert list((workspace / "evidence").iterdir()) == []

    report = reports.create_report(case_id=1)
    assert report.is_file()
    assert report.read_bytes().startswith(b"%PDF")
    with db.connection() as conn:
        row = conn.execute(
            "SELECT case_id FROM generated_reports WHERE filename=?",
            (report.name,)
        ).fetchone()
    assert row["case_id"] == 1


def test_case_crud_default_scope_and_report_notes(workspace, tmp_path, monkeypatch):
    source = tmp_path / "default-case.txt"
    source.write_text(
        "event at 2025-04-05T06:07:08Z device DEV-23 transaction TX-000123",
        encoding="utf-8"
    )
    client = TestClient(main.app)
    with client:
        default_case = client.get("/api/cases").json()[0]
        assert default_case["id"] == 1
        assert default_case["case_number"] == "CASE-DEFAULT"
        assert default_case["status"] == "open"

        created_response = client.post(
            "/api/cases",
            json={
                "case_number": "CASE-2025-42",
                "name": "Separate investigation",
                "description": "Case-scoped report"
            }
        )
        assert created_response.status_code == 200
        created = created_response.json()
        assert created["case_number"] == "CASE-2025-42"
        assert created["status"] == "open"
        updated_response = client.patch(
            f"/api/cases/{created['id']}",
            json={"status": "closed"}
        )
        assert updated_response.status_code == 200
        assert updated_response.json()["status"] == "closed"
        assert updated_response.json()["name"] == "Separate investigation"

        uploaded_default = client.post(
            "/api/evidence/upload",
            files={"file": ("default-case.txt", source.read_bytes(), "text/plain")}
        )
        uploaded_other = client.post(
            "/api/evidence/upload",
            data={"case_id": str(created["id"])},
            files={"file": ("other-case.txt", b"private other case record", "text/plain")}
        )
        assert uploaded_default.status_code == 200
        assert uploaded_other.status_code == 200
        default_evidence = uploaded_default.json()
        assert [item["filename"] for item in client.get("/api/evidence").json()] == [
            "default-case.txt"
        ]
        assert client.get(
            f"/api/evidence/{default_evidence['id']}/records"
        ).json()[0]["source_ref"] == "line:1"
        assert client.get("/api/dashboard").json()["evidence_files"] == 1
        timeline = client.get("/api/timeline").json()
        assert timeline["total"] == 1
        assert timeline["items"][0]["timestamp_utc"] == "2025-04-05T06:07:08+00:00"
        assert client.get("/api/audit").json()
        monkeypatch.setattr(
            main, "hybrid_search",
            lambda _question, _top_k, case_id: [{"case_id": case_id}]
        )
        assert client.post("/api/search", json={"question": "find event"}).json()[
            "results"
        ] == [{"case_id": 1}]
        monkeypatch.setattr(
            main, "investigate",
            lambda _question, _top_k, _use_ollama, case_id, _user_id: {"case_id": case_id}
        )
        assert client.post(
            "/api/investigate", json={"question": "find event"}
        ).json() == {"case_id": 1}

        report_response = client.post(
            f"/api/reports/generate?case_id={created['id']}",
            json={"notes": "Review the preserved local export."}
        )
        assert report_response.status_code == 200
        report_path = reports.REPORT_DIR / report_response.json()["filename"]
        with fitz.open(report_path) as document:
            report_text = "\n".join(page.get_text() for page in document)
        assert "CASE-2025-42" in report_text
        assert "Review the preserved local export." in report_text
        assert "Evidence Inventory" in report_text
        assert "Scope, Provenance" in report_text
        assert client.post("/api/reports/generate").status_code == 200
        case_audit = client.get(f"/api/audit?case_id={created['id']}").json()
        assert {item["action"] for item in case_audit} >= {
            "case_created", "case_updated", "report_generated"
        }


def test_report_contains_full_digest_and_empty_case_sections(workspace, tmp_path):
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO cases(case_number, name, description, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("CASE-EMPTY", "Empty case", "", "open", "2025-01-01", "2025-01-01")
        )
        empty_case_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    empty_report = reports.create_report(empty_case_id)
    with fitz.open(empty_report) as document:
        empty_text = "\n".join(page.get_text() for page in document)
    assert "No extracted records are available" in empty_text
    assert "No valid timestamped events" in empty_text

    source = tmp_path / "full-digest.txt"
    source.write_text("timestamp 2025-01-01T00:00:00Z entity DEV-01", encoding="utf-8")
    imported = ingest_file(source, original_filename="full-digest.txt", case_id=1)
    report = reports.create_report(1, investigator_notes="Digest verification note.")
    with fitz.open(report) as document:
        report_text = "\n".join(page.get_text() for page in document)
    with db.connection() as conn:
        digest = conn.execute(
            "SELECT sha256 FROM evidence_files WHERE id=?",
            (imported["id"],)
        ).fetchone()["sha256"]
    assert digest in "".join(report_text.split())
    assert "Digest verification note." in report_text
    assert "Key Entity & Co-Occurrence Highlights" in report_text
    assert "Recent Audit Activity" in report_text


def test_database_insertion_failure_cleans_up_new_file(workspace, tmp_path):
    source = tmp_path / "event.txt"
    source.write_text("An event record", encoding="utf-8")
    with db.connection() as conn:
        conn.execute(
            "CREATE TRIGGER reject_record BEFORE INSERT ON records "
            "BEGIN SELECT RAISE(FAIL, 'test insertion failure'); END"
        )

    with pytest.raises(sqlite3.IntegrityError, match="test insertion failure"):
        ingest_file(source, original_filename="event.txt")

    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence_files").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
    assert list((workspace / "evidence").iterdir()) == []


def test_upload_limit_and_case_isolation(workspace, tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 4)
    client = TestClient(main.app)
    with client:
        created = client.post("/api/cases", json={"name": "Separate Case"}).json()
        response = client.post(
            "/api/evidence/upload",
            data={"case_id": "1"},
            files={"file": ("large.txt", b"12345", "text/plain")}
        )
        assert response.status_code == 413
        assert client.get("/api/evidence?case_id=1").json() == []
        assert client.get(f"/api/evidence?case_id={created['id']}").json() == []


def test_upload_verify_and_delete_keep_original_file(workspace):
    client = TestClient(main.app)
    with client:
        uploaded = client.post(
            "/api/evidence/upload",
            data={"case_id": "1"},
            files={"file": ("source-evidence.txt", b"evidence record", "text/plain")}
        )
        assert uploaded.status_code == 200
        evidence = uploaded.json()
        assert evidence["filename"] == "source-evidence.txt"

        verified = client.post(f"/api/evidence/{evidence['id']}/verify?case_id=1")
        assert verified.status_code == 200
        assert verified.json() == {
            "evidence_id": evidence["id"],
            "filename": "source-evidence.txt",
            "expected_sha256": evidence["sha256"],
            "actual_sha256": evidence["sha256"],
            "file_exists": True,
            "matches": True
        }
        with db.connection() as conn:
            stored_path = conn.execute(
                "SELECT stored_path FROM evidence_files WHERE id=?",
                (evidence["id"],)
            ).fetchone()["stored_path"]

        deleted = client.delete(f"/api/evidence/{evidence['id']}?case_id=1")
        assert deleted.status_code == 200
        assert Path(stored_path).is_file()
        with db.connection() as conn:
            assert conn.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0] == 0
            audit_event = conn.execute(
                "SELECT action FROM audit_log WHERE action='evidence_integrity_checked'"
            ).fetchone()
        assert audit_event["action"] == "evidence_integrity_checked"


def test_fastapi_offline_endpoint_smoke_suite(workspace):
    client = TestClient(main.app)
    with client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        uploaded = client.post(
            "/api/evidence/upload",
            files={
                "file": (
                    "smoke-evidence.txt",
                    b"2025-06-07T08:09:10Z email smoke@example.test device DEV-55",
                    "text/plain"
                )
            }
        )
        assert uploaded.status_code == 200

        investigation = client.post(
            "/api/investigate",
            json={"question": "Find the record for device DEV-55"}
        )
        assert investigation.status_code == 200
        investigation_result = investigation.json()
        assert investigation_result["mode"] == "evidence_only"
        assert investigation_result["citations"]

        timeline = client.get("/api/timeline")
        graph = client.get("/api/graph")
        report = client.post("/api/reports/generate", json={"notes": "Offline smoke test."})
        audit_log = client.get("/api/audit")
        assert timeline.status_code == 200
        assert timeline.json()["total"] == 1
        assert graph.status_code == 200
        assert graph.json()["nodes"]
        assert report.status_code == 200
        assert (reports.REPORT_DIR / report.json()["filename"]).is_file()
        assert audit_log.status_code == 200
        assert audit_log.json()


def test_empty_default_case_and_invalid_uploads_are_safe(workspace):
    client = TestClient(main.app)
    with client:
        assert client.get("/api/evidence").json() == []
        assert client.get("/api/dashboard").json()["records"] == 0
        assert client.get("/api/timeline").json()["total"] == 0
        assert client.get("/api/graph").json()["nodes"] == []
        assert client.post(
            "/api/search", json={"question": "missing record"}
        ).json()["results"] == []
        empty_investigation = client.post(
            "/api/investigate", json={"question": "missing record"}
        ).json()
        assert empty_investigation["mode"] == "evidence_only"
        assert empty_investigation["citations"] == []

        unsupported = client.post(
            "/api/evidence/upload",
            files={"file": ("unsupported.exe", b"not supported", "application/octet-stream")}
        )
        malformed = client.post(
            "/api/evidence/upload",
            files={"file": ("malformed.json", b"{", "application/json")}
        )
        assert unsupported.status_code == 415
        assert malformed.status_code == 400
        assert client.get("/api/evidence").json() == []
        assert list(ingest.UPLOAD_DIR.iterdir()) == []


def test_auth_registration_login_logout_and_user_case_isolation(workspace):
    legacy_source = workspace / "legacy-before-registration.txt"
    legacy_source.write_text("pre-account local workspace record", encoding="utf-8")
    ingest_file(legacy_source, case_id=1)
    client = TestClient(main.app)
    with client:
        first = client.post("/api/auth/register", json={
            "full_name": "Alex Investigator",
            "email": "Alex@example.test",
            "password": "Forensic-Passphrase1!"
        })
        second = client.post("/api/auth/register", json={
            "full_name": "Sam Investigator",
            "email": "sam@example.test",
            "password": "Forensic-Passphrase2!"
        })
        assert first.status_code == 201
        assert second.status_code == 201
        first_registration, second_registration = first.json(), second.json()
        first_data, second_data = first_registration, second_registration
        assert "access_token" not in first_registration
        assert first_registration["dev_verification_code"].isdigit()
        assert len(first_registration["dev_verification_code"]) == 6
        assert first_data["user"]["email"] == "alex@example.test"
        with db.connection() as conn:
            password_hash = conn.execute(
                "SELECT password_hash FROM users WHERE id=?",
                (first_data["user"]["id"],)
            ).fetchone()["password_hash"]
        assert password_hash != "Forensic-Passphrase1!"
        assert "Forensic-Passphrase1!" not in password_hash
        assert first_data["user"]["is_verified"] is False
        assert client.post("/api/auth/login", json={
            "email": "alex@example.test", "password": "Forensic-Passphrase1!"
        }).status_code == 403
        first_verified = client.post("/api/auth/verify-email", json={
            "email": first_data["email"],
            "code": first_data["dev_verification_code"],
        })
        second_verified = client.post("/api/auth/verify-email", json={
            "email": second_data["email"],
            "code": second_data["dev_verification_code"],
        })
        assert first_verified.status_code == 200
        assert second_verified.status_code == 200
        assert first_verified.json()["user"]["is_verified"] is True
        first_headers = {
            "Authorization": f"Bearer {first_verified.json()['access_token']}"
        }
        second_headers = {
            "Authorization": f"Bearer {second_verified.json()['access_token']}"
        }

        first_cases = client.get("/api/cases", headers=first_headers).json()
        second_cases = client.get("/api/cases", headers=second_headers).json()
        assert len(first_cases) == 1
        assert len(second_cases) == 1
        first_case_id = first_cases[0]["id"]
        second_case_id = second_cases[0]["id"]
        assert first_case_id != second_case_id
        assert client.get(
            "/api/evidence", headers=first_headers
        ).json()[0]["filename"] == "legacy-before-registration.txt"
        created = client.post(
            "/api/cases",
            headers=first_headers,
            json={"case_number": "CASE-ALPHA", "name": "Alpha case"}
        )
        assert created.status_code == 200
        assert len(client.get("/api/cases", headers=first_headers).json()) == 2
        assert len(client.get("/api/cases", headers=second_headers).json()) == 1
        assert client.get(
            f"/api/dashboard?case_id={first_case_id}", headers=second_headers
        ).status_code == 404
        for path in ("evidence", "timeline", "graph", "reports", "audit"):
            assert client.get(
                f"/api/{path}?case_id={first_case_id}", headers=second_headers
            ).status_code == 404
        assert client.post(
            "/api/search",
            headers=second_headers,
            json={"question": "private case query", "case_id": first_case_id}
        ).status_code == 404
        assert client.post(
            "/api/investigate",
            headers=second_headers,
            json={"question": "private case query", "case_id": first_case_id}
        ).status_code == 404
        user_audit = client.get("/api/audit", headers=first_headers).json()
        assert all(row["user_id"] == first_data["user"]["id"] for row in user_audit if row["user_id"])
        assert any(row["action"] == "user_registered" for row in user_audit)

        login = client.post("/api/auth/login", json={
            "email": "ALEX@example.test",
            "password": "Forensic-Passphrase1!"
        })
        assert login.status_code == 200
        login_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert client.get("/api/auth/me", headers=login_headers).json()["id"] == first_data["user"]["id"]
        login_audit = client.get("/api/audit", headers=login_headers).json()
        assert any(
            row["action"] == "user_login"
            and row["user_email"] == first_data["user"]["email"]
            for row in login_audit
        )
        assert client.post("/api/auth/logout", headers=login_headers).json()["status"] == "logged_out"
        assert client.get("/api/auth/me", headers=login_headers).status_code == 401
        assert any(
            row["action"] == "user_logout"
            for row in client.get("/api/audit", headers=first_headers).json()
        )
        assert client.post("/api/auth/login", json={
            "email": "alex@example.test", "password": "incorrect-password"
        }).status_code == 401
        assert client.post("/api/auth/register", json={
            "full_name": "Duplicate", "email": "alex@example.test",
            "password": "Different-Passphrase3!"
        }).status_code == 409
        assert client.post("/api/auth/register", json={
            "full_name": "Short Password", "email": "short@example.test",
            "password": "too-short"
        }).status_code == 422
        with db.connection() as conn:
            conn.execute(
                "UPDATE auth_tokens SET expires_at='2000-01-01T00:00:00+00:00' WHERE user_id=?",
                (second_data["user"]["id"],)
            )
        assert client.get("/api/auth/me", headers=second_headers).status_code == 401


def test_email_code_required_resend_and_verified_login(workspace, monkeypatch, caplog):
    codes = iter(("123456", "654321"))
    monkeypatch.setattr(auth, "_generate_verification_code", lambda: next(codes))
    client = TestClient(main.app)
    with client:
        registration = client.post("/api/auth/register", json={
            "full_name": "OTP Investigator",
            "email": "otp@example.test",
            "password": "Forensic-Password1!",
        })
        assert registration.status_code == 201
        registration_data = registration.json()
        assert "access_token" not in registration_data
        assert registration_data["dev_verification_code"] == "123456"
        assert "123456" in caplog.text
        with db.connection() as conn:
            stored_code = conn.execute(
                "SELECT verification_code, verification_expires_at "
                "FROM users WHERE email='otp@example.test'"
            ).fetchone()
        assert stored_code["verification_code"] != "123456"
        expiry = datetime.fromisoformat(stored_code["verification_expires_at"])
        assert 0 < (expiry - datetime.now(timezone.utc)).total_seconds() <= 15 * 60

        blocked_login = client.post("/api/auth/login", json={
            "email": "otp@example.test",
            "password": "Forensic-Password1!",
        })
        assert blocked_login.status_code == 403
        assert "verify your email" in blocked_login.json()["detail"].lower()

        invalid_code = client.post("/api/auth/verify-email", json={
            "email": "otp@example.test",
            "code": "000000",
        })
        assert invalid_code.status_code == 400

        resend = client.post("/api/auth/resend-code", json={"email": "otp@example.test"})
        assert resend.status_code == 200
        assert resend.json()["dev_verification_code"] == "654321"
        assert client.post("/api/auth/verify-email", json={
            "email": "otp@example.test",
            "code": "123456",
        }).status_code == 400

        verified = client.post("/api/auth/verify-email", json={
            "email": "otp@example.test",
            "code": "654321",
        })
        assert verified.status_code == 200
        assert verified.json()["user"]["is_verified"] is True
        assert client.post("/api/auth/login", json={
            "email": "otp@example.test",
            "password": "Forensic-Password1!",
        }).status_code == 200

        with db.connection() as conn:
            row = conn.execute(
                "SELECT verification_code, verification_expires_at, verification_attempts "
                "FROM users WHERE email='otp@example.test'"
            ).fetchone()
        assert row["verification_code"] is None
        assert row["verification_expires_at"] is None
        assert row["verification_attempts"] == 0


def test_expired_email_code_can_be_resent(workspace):
    client = TestClient(main.app)
    with client:
        registration = client.post("/api/auth/register", json={
            "full_name": "Expired OTP Investigator",
            "email": "expired@example.test",
            "password": "Forensic-Password1!",
        })
        assert registration.status_code == 201
        with db.connection() as conn:
            conn.execute(
                "UPDATE users SET verification_expires_at='2000-01-01T00:00:00+00:00' "
                "WHERE email='expired@example.test'"
            )
        expired = client.post("/api/auth/verify-email", json={
            "email": "expired@example.test",
            "code": registration.json()["dev_verification_code"],
        })
        assert expired.status_code == 400
        resent = client.post("/api/auth/resend-code", json={
            "email": "expired@example.test"
        })
        assert resent.status_code == 200
        assert resent.json()["dev_verification_code"]


def test_smtp_verification_delivery_does_not_expose_dev_code(workspace, monkeypatch):
    sent_messages = []
    monkeypatch.setattr(auth, "_generate_verification_code", lambda: "314159")

    class FakeSMTP:
        def __init__(self, _host, _port, timeout):
            assert timeout == 10

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self):
            pass

        def starttls(self, context):
            assert context is not None

        def login(self, username, password):
            assert username == "forensiq-user"
            assert password == "smtp-password "

        def send_message(self, message):
            sent_messages.append(message)

    monkeypatch.setattr(auth.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("FORENSIQ_SMTP_HOST", "smtp.example.net")
    monkeypatch.setenv("FORENSIQ_SMTP_PORT", "587")
    monkeypatch.setenv("FORENSIQ_SMTP_USER", "forensiq-user")
    monkeypatch.setenv("FORENSIQ_SMTP_PASS", "smtp-password ")
    monkeypatch.setenv("FORENSIQ_SMTP_FROM", "noreply@example.net")
    monkeypatch.setenv("FORENSIQ_DEV_SHOW_OTP", "1")

    with TestClient(main.app) as client:
        response = client.post("/api/auth/register", json={
            "full_name": "Test Investigator",
            "email": "analyst@example.test",
            "password": "StrongPassword123!",
        })

    assert response.status_code == 201
    assert "dev_verification_code" not in response.json()
    assert len(sent_messages) == 1
    plain_part = sent_messages[0].get_body(preferencelist=("plain",))
    assert plain_part is not None
    assert "314159" in plain_part.get_content()
    assert sent_messages[0]["Subject"] == "ForensiQ AI Investigator Verification Code"
    html_part = sent_messages[0].get_body(preferencelist=("html",))
    assert html_part is not None
    assert "ForensiQ AI Investigator Verification Code" in html_part.get_content()
    assert "analyst@example.test" == sent_messages[0]["To"]


def test_registration_requires_smtp_when_dev_otp_is_disabled(workspace, monkeypatch):
    monkeypatch.setenv("FORENSIQ_DEV_SHOW_OTP", "0")

    with TestClient(main.app) as client:
        response = client.post("/api/auth/register", json={
            "full_name": "Test Investigator",
            "email": "analyst@example.test",
            "password": "StrongPassword123!",
        })

    assert response.status_code == 503
    assert "FORENSIQ_SMTP_USER" in response.json()["detail"]
    assert "backend/.env" in response.json()["detail"]
    assert "dev_verification_code" not in response.json()


@pytest.mark.parametrize(
    ("password", "missing_rule"),
    [
        ("A1!bcdef", "at least 12 characters"),
        ("lowercase123!", "uppercase letter"),
        ("UPPERCASE123!", "lowercase letter"),
        ("PasswordOnly!!", "digit"),
        ("Password1234", "special symbol"),
    ],
)
def test_password_strength_rejects_each_missing_requirement(password, missing_rule):
    with pytest.raises(ValueError, match=missing_rule):
        auth.validate_password_strength(password)


def test_email_validation_normalization_reserved_domains_and_dns_fallback(monkeypatch):
    monkeypatch.setenv("FORENSIQ_ALLOW_TEST_EMAILS", "1")
    assert auth.validate_email_address("  Agent+One@Example.Test ") == "agent+one@example.test"
    assert auth.validate_email_address("user@mailinator.com") == "user@mailinator.com"
    with pytest.raises(ValueError, match="valid email"):
        auth.validate_email_address("not-an-email")
    with pytest.raises(ValueError):
        auth.validate_email_address("analyst@agency.c")

    monkeypatch.delenv("FORENSIQ_ALLOW_TEST_EMAILS", raising=False)
    for domain in (
        "example.com",
        "test.com",
        "mailinator.com",
        "tempmail.com",
        "10minutemail.com",
        "fake.com",
    ):
        with pytest.raises(ValueError, match="reserved"):
            auth.validate_email_address(f"analyst@{domain}")

    def domain_does_not_exist(_domain):
        raise ValueError("The email domain does not exist.")

    monkeypatch.setattr(auth, "_check_domain_dns", domain_does_not_exist)
    with pytest.raises(ValueError, match="domain does not exist"):
        auth.validate_email_address("analyst@missing-qzvwx123.com")

    monkeypatch.setattr(auth, "_check_domain_dns", lambda _domain: None)
    assert auth.validate_email_address("analyst@agency.com") == "analyst@agency.com"


def test_dns_domain_verification_handles_nxdomain_and_offline(monkeypatch):
    dns_resolver = pytest.importorskip("dns.resolver")

    def nonexistent(_self, _domain, _record_type, lifetime):
        raise dns_resolver.NXDOMAIN()

    monkeypatch.setattr(dns_resolver.Resolver, "resolve", nonexistent)
    with pytest.raises(ValueError, match="domain does not exist"):
        auth._check_domain_dns("missing.example.com")

    def offline(_self, _domain, _record_type, lifetime):
        raise dns_resolver.NoNameservers()

    monkeypatch.setattr(dns_resolver.Resolver, "resolve", offline)
    auth._check_domain_dns("offline.example.com")


def test_dns_domain_verification_uses_address_fallback(monkeypatch):
    dns_resolver = pytest.importorskip("dns.resolver")

    def resolve(_self, _domain, record_type, lifetime):
        if record_type == "MX":
            raise dns_resolver.NoAnswer()
        if record_type == "A":
            return ["192.0.2.10"]
        raise dns_resolver.NoAnswer()

    monkeypatch.setattr(dns_resolver.Resolver, "resolve", resolve)
    auth._check_domain_dns("mailhost.example.com")


def test_existing_users_table_migrates_is_verified(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy-auth.db"
    with sqlite3.connect(database_path) as conn:
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, full_name TEXT NOT NULL, "
            "email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, "
            "role TEXT NOT NULL DEFAULT 'investigator', created_at TEXT NOT NULL)"
        )
    monkeypatch.setattr(db, "DB_PATH", database_path)

    db.init_db()

    with db.connection() as conn:
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        conn.execute(
            "INSERT INTO users(full_name, email, password_hash, role, is_verified, created_at) "
            "VALUES ('Verified User', 'verified@agency.com', 'hash', 'investigator', 1, '2025-01-01')"
        )
    db.init_db()
    with db.connection() as conn:
        user = conn.execute(
            "SELECT is_verified, verification_code, verification_expires_at, "
            "verification_attempts FROM users WHERE email='verified@agency.com'"
        ).fetchone()
    assert {"is_verified", "verification_code", "verification_expires_at"} <= columns
    assert user["is_verified"] == 1
    assert user["verification_code"] is None
    assert user["verification_expires_at"] is None
    assert user["verification_attempts"] == 0


def test_init_db_purges_unverified_users_and_keeps_verified_data(workspace, monkeypatch):
    evidence_dir = workspace / "purge-evidence"
    report_dir = workspace / "purge-reports"
    evidence_dir.mkdir()
    report_dir.mkdir()
    monkeypatch.setattr(db, "UPLOAD_DIR", evidence_dir)
    monkeypatch.setattr(db, "REPORT_DIR", report_dir)

    def add_account(email, is_verified):
        stored_path = evidence_dir / f"{email.split('@')[0]}.txt"
        stored_path.write_text("test evidence", encoding="utf-8")
        report_name = f"{email.split('@')[0]}.pdf"
        (report_dir / report_name).write_bytes(b"test report")
        with db.connection() as conn:
            user_id = conn.execute(
                "INSERT INTO users(full_name, email, password_hash, role, is_verified, created_at) "
                "VALUES (?, ?, 'hash', 'investigator', ?, '2026-01-01')",
                (email.split("@")[0], email, is_verified)
            ).lastrowid
            case_id = conn.execute(
                "INSERT INTO cases(case_number, name, description, status, created_at, updated_at, user_id) "
                "VALUES (?, ?, '', 'open', '2026-01-01', '2026-01-01', ?)",
                (f"CASE-{user_id}", email, user_id)
            ).lastrowid
            evidence_id = conn.execute(
                "INSERT INTO evidence_files(case_id, filename, stored_path, sha256, file_type, "
                "size_bytes, imported_at) VALUES (?, ?, ?, 'digest', '.txt', 13, '2026-01-01')",
                (case_id, stored_path.name, str(stored_path))
            ).lastrowid
            record_id = conn.execute(
                "INSERT INTO records(evidence_file_id, source_ref, record_type, content) "
                "VALUES (?, 'row 1', 'text', ?)",
                (evidence_id, f"content for {email}")
            ).lastrowid
            conn.execute(
                "INSERT INTO records_fts(content, record_type, filename, record_id) "
                "VALUES (?, 'text', ?, ?)",
                (f"content for {email}", stored_path.name, str(record_id))
            )
            conn.execute(
                "INSERT INTO investigation_history(user_id, case_id, question, answer, mode, "
                "citations_json, limitations_json, created_at) "
                "VALUES (?, ?, 'question', 'answer', 'evidence_only', '[]', '[]', '2026-01-01')",
                (user_id, case_id)
            )
            conn.execute(
                "INSERT INTO investigation_findings(case_id, question, answer, mode, citations_json, created_at) "
                "VALUES (?, 'question', 'answer', 'evidence_only', '[]', '2026-01-01')",
                (case_id,)
            )
            conn.execute(
                "INSERT INTO generated_reports(case_id, filename, generated_at) "
                "VALUES (?, ?, '2026-01-01')",
                (case_id, report_name)
            )
            conn.execute(
                "INSERT INTO auth_tokens(token_hash, user_id, created_at, expires_at) "
                "VALUES (?, ?, '2026-01-01', '2099-01-01')",
                (f"token-{user_id}", user_id)
            )
            conn.execute(
                "INSERT INTO audit_log(case_id, user_id, user_email, action, details, created_at) "
                "VALUES (?, ?, ?, 'test_action', 'details', '2026-01-01')",
                (case_id, user_id, email)
            )
        return user_id, case_id, stored_path, report_dir / report_name

    stale = add_account("stale@example.test", 0)
    verified = add_account("verified@example.test", 1)

    stats = db.init_db()

    assert stats == {"users": 1, "cases": 1, "evidence_files": 1, "records": 1, "reports": 1}
    assert not stale[2].exists()
    assert not stale[3].exists()
    assert verified[2].exists()
    assert verified[3].exists()
    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert conn.execute(
            "SELECT email FROM users"
        ).fetchone()["email"] == "verified@example.test"
        assert conn.execute("SELECT COUNT(*) FROM evidence_files").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM investigation_history").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='stale_unverified_user_purged' "
            "AND user_email='stale@example.test'"
        ).fetchone()[0] == 1


def test_purge_users_script_all_existing_uses_configured_temporary_database(tmp_path, monkeypatch):
    data_dir = tmp_path / "purge-cli-data"
    evidence_dir = data_dir / "evidence"
    report_dir = data_dir / "reports"
    evidence_dir.mkdir(parents=True)
    report_dir.mkdir()
    monkeypatch.setattr(db, "DB_PATH", data_dir / "forensiq.db")
    monkeypatch.setattr(db, "UPLOAD_DIR", evidence_dir)
    monkeypatch.setattr(db, "REPORT_DIR", report_dir)
    db.init_db()
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO users(full_name, email, password_hash, role, is_verified, created_at) "
            "VALUES ('Existing User', 'existing@example.test', 'hash', 'investigator', 1, '2026-01-01')"
        )
    script = Path(__file__).resolve().parents[2] / "scripts" / "purge_users.py"
    environment = os.environ.copy()
    environment["FORENSIQ_DATA_DIR"] = str(data_dir)
    result = subprocess.run(
        [sys.executable, str(script), "--all-existing"],
        capture_output=True,
        text=True,
        env=environment,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "Purged 1 user(s)" in result.stdout
    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
        assert conn.execute(
            "SELECT action FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()["action"] == "all_existing_users_purged"


def test_registration_rejects_invalid_email_and_weak_password(workspace, monkeypatch):
    monkeypatch.delenv("FORENSIQ_ALLOW_TEST_EMAILS")
    client = TestClient(main.app)
    with client:
        invalid_domain = client.post("/api/auth/register", json={
            "full_name": "Analyst",
            "email": "analyst@mailinator.com",
            "password": "Forensic-Password1!"
        })
        weak_password = client.post("/api/auth/register", json={
            "full_name": "Analyst",
            "email": "analyst@example.test",
            "password": "lowercase123!"
        })
    assert invalid_domain.status_code == 422
    assert "reserved" in invalid_domain.json()["detail"]
    assert weak_password.status_code == 422
    assert "uppercase letter" in str(weak_password.json()["detail"])


def test_investigation_history_persists_and_is_user_scoped(workspace):
    client = TestClient(main.app)
    with client:
        registered, registered_auth = register_verified(
            client,
            full_name="Case Investigator",
            email="history@example.test",
            password="History-Passphrase123!",
        )
        owner_headers = {
            "Authorization": f"Bearer {registered_auth['access_token']}"
        }
        owner_case = client.get("/api/cases", headers=owner_headers).json()[0]["id"]
        _, other_auth = register_verified(
            client,
            full_name="Other Investigator",
            email="other@example.test",
            password="Other-Passphrase1234!",
        )
        other_headers = {"Authorization": f"Bearer {other_auth['access_token']}"}
        upload = client.post(
            "/api/evidence/upload",
            headers=owner_headers,
            data={"case_id": str(owner_case)},
            files={"file": ("history.txt", b"Device DEV-44 observed during local login.", "text/plain")}
        )
        assert upload.status_code == 200
        investigation = client.post(
            "/api/investigate",
            headers=owner_headers,
            json={
                "question": "What does the evidence say about DEV-44?",
                "case_id": owner_case
            }
        )
        assert investigation.status_code == 200
        result = investigation.json()
        assert result["citations"]

        history_response = client.get(
            f"/api/investigate/history?case_id={owner_case}",
            headers=owner_headers
        )
        assert history_response.status_code == 200
        history = history_response.json()
        assert len(history) == 1
        assert history[0]["question"] == result["question"]
        assert history[0]["answer"] == result["answer"]
        assert history[0]["mode"] == result["mode"]
        assert history[0]["citations"] == result["citations"]
        assert history[0]["limitations"] == result["limitations"]
        assert client.get(
            f"/api/investigate/history?case_id={owner_case}",
            headers=other_headers
        ).status_code == 404
        assert client.delete(
            f"/api/investigate/history/{history[0]['id']}",
            headers=other_headers
        ).status_code == 404
        deleted = client.delete(
            f"/api/investigate/history/{history[0]['id']}?case_id={owner_case}",
            headers=owner_headers
        )
        assert deleted.status_code == 200
        assert client.get(
            f"/api/investigate/history?case_id={owner_case}",
            headers=owner_headers
        ).json() == []
        db.init_db()
        assert client.get(
            f"/api/investigate/history?case_id={owner_case}",
            headers=owner_headers
        ).json() == []


def test_api_requires_authentication_without_anonymous_compatibility(workspace, monkeypatch):
    monkeypatch.delenv("FORENSIQ_ALLOW_ANONYMOUS")
    client = TestClient(main.app)
    with client:
        assert client.get("/api/cases").status_code == 401
        assert client.get("/api/auth/me").status_code == 401
