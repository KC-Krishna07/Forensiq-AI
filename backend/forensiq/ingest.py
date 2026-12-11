import hashlib, json, re, shutil
from datetime import datetime, timezone
from pathlib import Path
from .config import UPLOAD_DIR
from .db import connection, audit
from .classification import classify_event_type
from .parsers import parse_file
from .timestamps import extract_timestamp, parse_timestamp
ENTITY_PATTERNS = {
    "email": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    "url": r"\bhttps?://[^\s<>\"']+",
    "phone": r"(?<!\w)(?:\+?\d[\d .()-]{7,}\d)(?!\w)",
    "transaction_id": r"\b(?:transaction(?:[_ ]?id)?|txn|tx)\s*[:#=-]?\s*([A-Z0-9][A-Z0-9-]{2,})\b",
    "case_reference": r"\b(?:case(?:[_ ]?(?:reference|ref|id))?|reference)\s*[:#=-]?\s*([A-Z0-9][A-Z0-9-]{2,})\b",
    "account_identifier": r"\b(?:account(?:[_ ]?id)?|acct|acc)\s*[:#=-]?\s*([A-Z0-9][A-Z0-9-]{2,})\b",
    "case_ref": r"\b(?:Q-\d{5,}|CASE-[A-Z0-9][A-Z0-9-]{1,})\b",
    "device_id": r"\bDEV-[A-Z0-9][A-Z0-9-]{1,}\b",
    "ipv4": (
        r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?![\w.])"
    )
}
PERSON_PATTERN = re.compile(
    r"(?i:\b(?:person|sender|recipient|from|to|contact(?:_name)?)\s*:\s*)"
    r"([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+)+)"
)

def sha256_file(path: Path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def extract_metadata(content: str):
    timestamp, _ = extract_timestamp(content)
    entities = []
    for kind, pattern in ENTITY_PATTERNS.items():
        for match in re.finditer(pattern, content, flags=re.I):
            value = match.group(1) if kind in {"transaction_id", "case_reference", "account_identifier"} else match.group(0)
            if kind == "transaction_id" and match.group(0).casefold().startswith("tx-"):
                value = match.group(0)
            if kind == "case_reference" and re.match(r"(?i)^case-[a-z0-9]", match.group(0)):
                continue
            if kind == "ipv4":
                context = content[max(0, match.start() - 24):match.start()]
                if re.search(r"(?i)\b(?:version|ver|release|build)\s*(?:[:=]\s*|v)?$", context):
                    continue
            cleaned = re.sub(r"\s+", " ", value.rstrip(".,;)")).strip()
            if kind == "email":
                cleaned = cleaned.casefold()
            item = {"type": kind, "value": cleaned}
            if item not in entities:
                entities.append(item)
    for match in PERSON_PATTERN.finditer(content):
        item = {"type": "person", "value": re.sub(r"\s+", " ", match.group(1)).strip()}
        if item not in entities:
            entities.append(item)
    return timestamp, entities


def _timestamp_utc(value: str | None):
    parsed = parse_timestamp(value)
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def ingest_file(
    source: Path,
    original_filename: str | None = None,
    case_id: int | None = None,
    *,
    filename: str | None = None
):
    case_id = 1 if case_id is None else case_id
    if not source.is_file():
        raise ValueError("Upload is not a file.")
    if filename is not None:
        if original_filename is not None:
            raise ValueError("Specify only one of original_filename or filename.")
        original_filename = filename
    original_name = Path(original_filename or source.name).name
    digest = sha256_file(source)
    with connection() as conn:
        duplicate = conn.execute(
            "SELECT id, filename, extraction_status FROM evidence_files WHERE case_id=? AND sha256=?",
            (case_id, digest)
        ).fetchone()
    if duplicate:
        audit(
            "evidence_duplicate_skipped",
            f"evidence_id={duplicate['id']}; sha256={digest}",
            case_id
        )
        return {
            "id": duplicate["id"],
            "filename": duplicate["filename"],
            "sha256": digest,
            "records_imported": 0,
            "extraction_status": duplicate["extraction_status"],
            "duplicate": True
        }

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", original_name) or "evidence"
    stored = UPLOAD_DIR / f"{digest}_{safe_name}"
    copied = not stored.exists()
    duplicate_result = None
    duplicate_stored_path = None
    try:
        if copied:
            shutil.copy2(source, stored)
        parsed = parse_file(stored)
        now = datetime.now(timezone.utc).isoformat()
        with connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            duplicate = conn.execute(
                "SELECT id, filename, stored_path, extraction_status "
                "FROM evidence_files WHERE case_id=? AND sha256=?",
                (case_id, digest)
            ).fetchone()
            if duplicate:
                duplicate_stored_path = duplicate["stored_path"]
                duplicate_result = {
                    "id": duplicate["id"],
                    "filename": duplicate["filename"],
                    "sha256": digest,
                    "records_imported": 0,
                    "extraction_status": duplicate["extraction_status"],
                    "duplicate": True
                }
            else:
                cur = conn.execute(
                    "INSERT INTO evidence_files(case_id, filename, stored_path, sha256, file_type, size_bytes, imported_at, extraction_status, extraction_error) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (case_id, original_name, str(stored), digest, source.suffix.lower(), source.stat().st_size,
                     now, "success", None)
                )
                file_id = cur.lastrowid
                for item in parsed:
                    timestamp, entities = extract_metadata(item["content"])
                    timestamp, timestamp_status = extract_timestamp(item["content"])
                    timestamp_utc = _timestamp_utc(timestamp)
                    cur = conn.execute(
                        "INSERT INTO records(evidence_file_id, source_ref, record_type, event_type, content, timestamp, timestamp_utc, timestamp_status, entities_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (file_id, item["source_ref"], item["record_type"],
                         classify_event_type(item["content"], item.get("event_type")),
                         item["content"], timestamp, timestamp_utc, timestamp_status, json.dumps(entities))
                    )
                    record_id = cur.lastrowid
                    conn.execute(
                        "INSERT INTO records_fts(content, record_type, filename, record_id) VALUES (?, ?, ?, ?)",
                        (item["content"], item["record_type"], original_name, str(record_id))
                    )
    except Exception:
        if copied and stored.exists():
            stored.unlink()
        raise

    if duplicate_result:
        if copied and duplicate_stored_path != str(stored) and stored.exists():
            stored.unlink()
        return duplicate_result

    action = "evidence_imported"
    audit(
        action,
        f"evidence_id={file_id}; sha256={digest}; records={len(parsed)}; status=success",
        case_id
    )
    return {
        "id": file_id,
        "filename": original_name,
        "sha256": digest,
        "records_imported": len(parsed),
        "size_bytes": source.stat().st_size,
        "extraction_status": "success",
        "error": None,
        "duplicate": False
    }


def verify_evidence_integrity(evidence_id: int):
    with connection() as conn:
        row = conn.execute(
            "SELECT case_id, filename, stored_path, sha256 FROM evidence_files WHERE id=?",
            (evidence_id,)
        ).fetchone()
    if not row:
        raise ValueError("Evidence not found.")
    path = Path(row["stored_path"]).resolve()
    if path.parent != UPLOAD_DIR.resolve():
        raise RuntimeError("Stored evidence location is outside the configured evidence directory.")
    file_exists = path.is_file()
    actual = sha256_file(path) if file_exists else None
    matches = actual is not None and actual == row["sha256"]
    status = "file_missing" if not file_exists else ("match" if matches else "mismatch")
    audit(
        "evidence_integrity_checked",
        f"evidence_id={evidence_id}; status={status}",
        row["case_id"]
    )
    return {
        "evidence_id": evidence_id,
        "filename": row["filename"],
        "expected_sha256": row["sha256"],
        "actual_sha256": actual,
        "file_exists": file_exists,
        "matches": matches
    }


def verify_evidence(evidence_id: int, case_id: int):
    with connection() as conn:
        row = conn.execute(
            "SELECT id FROM evidence_files WHERE id=? AND case_id=?",
            (evidence_id, case_id)
        ).fetchone()
    if not row:
        raise ValueError("Evidence not found in the selected case.")
    result = verify_evidence_integrity(evidence_id)
    status = "file_missing" if not result["file_exists"] else (
        "match" if result["matches"] else "mismatch"
    )
    return {**result, "status": status}
