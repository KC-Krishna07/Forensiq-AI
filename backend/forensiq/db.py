import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .config import DB_PATH, REPORT_DIR, UPLOAD_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'investigator',
    is_verified INTEGER NOT NULL DEFAULT 0,
    verification_code TEXT,
    verification_expires_at TEXT,
    verification_attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number TEXT NOT NULL DEFAULT 'CASE-DEFAULT',
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS evidence_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1 REFERENCES cases(id),
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    imported_at TEXT NOT NULL,
    extraction_status TEXT NOT NULL DEFAULT 'success',
    extraction_error TEXT
);
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_file_id INTEGER NOT NULL,
    source_ref TEXT NOT NULL,
    record_type TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'unknown',
    content TEXT NOT NULL,
    timestamp TEXT,
    timestamp_utc TEXT,
    timestamp_status TEXT NOT NULL DEFAULT 'missing',
    entities_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY(evidence_file_id) REFERENCES evidence_files(id)
);
CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
    content, record_type, filename UNINDEXED, record_id UNINDEXED,
    tokenize='unicode61'
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER DEFAULT 1 REFERENCES cases(id),
    user_id INTEGER REFERENCES users(id),
    user_email TEXT,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS investigation_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    question TEXT NOT NULL,
    answer TEXT NOT NULL,
    mode TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    case_id INTEGER NOT NULL REFERENCES cases(id),
    question TEXT NOT NULL,
    answer TEXT NOT NULL,
    mode TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    limitations_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    filename TEXT NOT NULL UNIQUE,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_evidence_id ON records(evidence_file_id);
"""


_SERIAL_TABLES = {
    "users",
    "cases",
    "evidence_files",
    "records",
    "audit_log",
    "investigation_findings",
    "investigation_history",
    "generated_reports",
}


class _HybridRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            key = tuple(self.keys())[key]
        return super().__getitem__(key)


class _PostgresCursor:
    def __init__(self, cursor, returns_id: bool = False):
        self._cursor = cursor
        self._returns_id = returns_id
        self._lastrowid = None
        self._lastrowid_read = False

    @property
    def lastrowid(self):
        if self._returns_id and not self._lastrowid_read:
            row = self._cursor.fetchone()
            self._lastrowid = None if row is None else row["id"]
            self._lastrowid_read = True
        return self._lastrowid

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _PostgresConnection:
    def __init__(self, conn, psycopg_module):
        self._conn = conn
        self._psycopg = psycopg_module

    def execute(self, sql, params=None):
        statement = _translate_placeholders(sql)
        if re.match(r"^\s*BEGIN\s+IMMEDIATE\b", statement, re.IGNORECASE):
            statement = re.sub(
                r"^\s*BEGIN\s+IMMEDIATE\b", "BEGIN", statement, count=1, flags=re.IGNORECASE
            )
        returns_id = False
        insert = re.match(
            r"^\s*INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\b",
            statement,
            re.IGNORECASE,
        )
        if insert and insert.group(1).lower() in _SERIAL_TABLES and not re.search(
            r"\bRETURNING\b", statement, re.IGNORECASE
        ):
            statement = statement.rstrip().rstrip(";") + " RETURNING id"
            returns_id = True
        try:
            cursor = self._conn.execute(statement, params)
        except self._psycopg.IntegrityError as exc:
            raise sqlite3.IntegrityError(str(exc)) from exc
        except self._psycopg.Error as exc:
            raise sqlite3.OperationalError(str(exc)) from exc
        return _PostgresCursor(cursor, returns_id)

    def executescript(self, script):
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def _database_url() -> str | None:
    return os.getenv("DATABASE_URL") or os.getenv("FORENSIQ_DATABASE_URL")


def _is_postgres_url(database_url: str | None) -> bool:
    return bool(database_url and database_url.lower().startswith(("postgres://", "postgresql://")))


def is_postgres() -> bool:
    return _is_postgres_url(_database_url())


def _translate_placeholders(sql: str) -> str:
    translated = []
    quote = None
    index = 0
    while index < len(sql):
        char = sql[index]
        if quote:
            translated.append(char)
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    translated.append(sql[index + 1])
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
            translated.append(char)
        elif char == "?":
            translated.append("%s")
        else:
            translated.append(char)
        index += 1
    return "".join(translated)


def _postgres_schema() -> str:
    schema = re.sub(
        r"CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5\(.*?\);",
        "CREATE TABLE IF NOT EXISTS records_fts "
        "(content TEXT, record_type TEXT, filename TEXT, record_id TEXT);",
        SCHEMA,
        flags=re.IGNORECASE | re.DOTALL,
    )
    schema = re.sub(
        r"\bINTEGER PRIMARY KEY AUTOINCREMENT\b",
        "SERIAL PRIMARY KEY",
        schema,
        flags=re.IGNORECASE,
    )
    return schema


def _postgres_columns(conn, table: str) -> set[str]:
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema=current_schema() AND table_name=?",
        (table,),
    ).fetchall()
    return {row["column_name"] for row in rows}


@contextmanager
def connection():
    database_url = _database_url()
    postgres = _is_postgres_url(database_url)
    if postgres:
        import psycopg
        from psycopg.rows import dict_row

        def hybrid_dict_row(cursor):
            make_row = dict_row(cursor)
            return lambda values: _HybridRow(make_row(values))

        normalized_url = database_url
        if normalized_url.lower().startswith("postgres://"):
            normalized_url = "postgresql://" + normalized_url[len("postgres://"):]
        raw_conn = psycopg.connect(normalized_url, row_factory=hybrid_dict_row)
        conn = _PostgresConnection(raw_conn, psycopg)
    else:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _cleanup_purged_files(paths: list[Path]) -> None:
    allowed_directories = (UPLOAD_DIR.resolve(), REPORT_DIR.resolve())
    for candidate in paths:
        path = candidate.resolve()
        if path.parent in allowed_directories and path.is_file():
            path.unlink()


def _purge_user_data(conn, all_existing: bool = False) -> tuple[dict, list[Path]]:
    user_selector = "1=1" if all_existing else "COALESCE(is_verified, 0)=0"
    case_selector = (
        "1=1" if all_existing
        else "user_id IN (SELECT id FROM users WHERE COALESCE(is_verified, 0)=0)"
    )
    evidence_case_selector = (
        "1=1" if all_existing
        else f"case_id IN (SELECT id FROM cases WHERE {case_selector})"
    )
    record_case_selector = (
        "1=1" if all_existing
        else "e.case_id IN (SELECT id FROM cases WHERE " + case_selector + ")"
    )
    report_case_selector = evidence_case_selector
    users = conn.execute(
        f"SELECT id, email FROM users WHERE {user_selector}"
    ).fetchall()
    cases = conn.execute(
        f"SELECT id FROM cases WHERE {case_selector}"
    ).fetchall()
    evidence_files = conn.execute(
        f"SELECT id, stored_path FROM evidence_files WHERE {evidence_case_selector}"
    ).fetchall()
    report_files = conn.execute(
        f"SELECT filename FROM generated_reports WHERE {report_case_selector}"
    ).fetchall()
    record_count = conn.execute(
        "SELECT COUNT(*) FROM records" if all_existing
        else "SELECT COUNT(*) FROM records WHERE evidence_file_id IN "
        f"(SELECT id FROM evidence_files WHERE {evidence_case_selector})"
    ).fetchone()[0]

    if not all_existing and not users:
        return {
            "users": 0,
            "cases": 0,
            "evidence_files": 0,
            "records": 0,
            "reports": 0,
        }, []

    if all_existing:
        conn.execute("DELETE FROM records_fts")
        conn.execute("DELETE FROM records")
    else:
        conn.execute(
            "DELETE FROM records_fts WHERE record_id IN ("
            "SELECT CAST(r.id AS TEXT) FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id "
            f"WHERE {record_case_selector})"
        )
        conn.execute(
            "DELETE FROM records WHERE evidence_file_id IN "
            f"(SELECT id FROM evidence_files WHERE {evidence_case_selector})"
        )
    if all_existing:
        conn.execute("DELETE FROM investigation_history")
        conn.execute("DELETE FROM investigation_findings")
        conn.execute("DELETE FROM generated_reports")
        conn.execute("DELETE FROM audit_log")
        conn.execute("DELETE FROM auth_tokens")
    else:
        conn.execute(
            "DELETE FROM investigation_history WHERE user_id IN "
            "(SELECT id FROM users WHERE COALESCE(is_verified, 0)=0) "
            "OR case_id IN (SELECT id FROM cases WHERE " + case_selector + ")"
        )
        conn.execute(
            "DELETE FROM investigation_findings WHERE case_id IN "
            "(SELECT id FROM cases WHERE " + case_selector + ")"
        )
        conn.execute(
            "DELETE FROM generated_reports WHERE case_id IN "
            "(SELECT id FROM cases WHERE " + case_selector + ")"
        )
        conn.execute(
            "DELETE FROM audit_log WHERE user_id IN "
            "(SELECT id FROM users WHERE COALESCE(is_verified, 0)=0) "
            "OR user_email IN (SELECT email FROM users WHERE COALESCE(is_verified, 0)=0) "
            "OR case_id IN (SELECT id FROM cases WHERE " + case_selector + ")"
        )
        conn.execute(
            "DELETE FROM auth_tokens WHERE user_id IN "
            "(SELECT id FROM users WHERE COALESCE(is_verified, 0)=0)"
        )
    conn.execute(
        "DELETE FROM evidence_files WHERE " + evidence_case_selector
    )
    conn.execute("DELETE FROM cases WHERE " + case_selector)
    conn.execute("DELETE FROM users WHERE " + user_selector)

    cleanup_paths = []
    for row in evidence_files:
        path = str(row["stored_path"])
        if not conn.execute(
            "SELECT 1 FROM evidence_files WHERE stored_path=? LIMIT 1", (path,)
        ).fetchone():
            cleanup_paths.append(Path(path))
    for row in report_files:
        filename = Path(row["filename"]).name
        if not conn.execute(
            "SELECT 1 FROM generated_reports WHERE filename=? LIMIT 1", (filename,)
        ).fetchone():
            cleanup_paths.append(REPORT_DIR / filename)

    if all_existing:
        if users or cases or evidence_files or report_files:
            conn.execute(
                "INSERT INTO audit_log(case_id, user_id, user_email, action, details, created_at) "
                "VALUES (NULL, NULL, NULL, 'all_existing_users_purged', ?, ?)",
                (
                    f"removed {len(users)} account(s), {len(cases)} case(s), "
                    f"{len(evidence_files)} evidence file record(s)",
                    _now()
                )
            )
    else:
        for user in users:
            conn.execute(
                "INSERT INTO audit_log(case_id, user_id, user_email, action, details, created_at) "
                "VALUES (NULL, NULL, ?, 'stale_unverified_user_purged', ?, ?)",
                (
                    user["email"],
                    "unverified investigator account and exclusively owned data purged",
                    _now()
                )
            )
    return {
        "users": len(users),
        "cases": len(cases),
        "evidence_files": len(evidence_files),
        "records": record_count,
        "reports": len(report_files),
    }, cleanup_paths


def purge_users(all_existing: bool = False) -> dict:
    with connection() as conn:
        stats, cleanup_paths = _purge_user_data(conn, all_existing=all_existing)
    _cleanup_purged_files(cleanup_paths)
    return stats


def init_db():
    cleanup_paths = []
    purge_stats = {
        "users": 0,
        "cases": 0,
        "evidence_files": 0,
        "records": 0,
        "reports": 0,
    }
    with connection() as conn:
        database_url = _database_url()
        postgres = _is_postgres_url(database_url)
        conn.executescript(_postgres_schema() if postgres else SCHEMA)
        now = _now()
        migrations = {
            "users": {
                "is_verified": "INTEGER NOT NULL DEFAULT 0",
                "verification_code": "TEXT",
                "verification_expires_at": "TEXT",
                "verification_attempts": "INTEGER NOT NULL DEFAULT 0"
            },
            "cases": {
                "case_number": "TEXT NOT NULL DEFAULT ''",
                "status": "TEXT NOT NULL DEFAULT 'open'",
                "created_at": "TEXT NOT NULL DEFAULT ''",
                "updated_at": "TEXT NOT NULL DEFAULT ''",
                "user_id": "INTEGER REFERENCES users(id)"
            },
            "evidence_files": {
                "case_id": "INTEGER DEFAULT 1",
                "extraction_status": "TEXT NOT NULL DEFAULT 'success'",
                "extraction_error": "TEXT",
            },
            "records": {
                "event_type": "TEXT NOT NULL DEFAULT 'unknown'",
                "timestamp_utc": "TEXT",
                "timestamp_status": "TEXT NOT NULL DEFAULT 'missing'"
            },
            "audit_log": {
                "case_id": "INTEGER DEFAULT 1",
                "user_id": "INTEGER REFERENCES users(id)",
                "user_email": "TEXT"
            },
        }
        added_columns = {table: set() for table in migrations}
        for table, columns in migrations.items():
            if postgres:
                existing = _postgres_columns(conn, table)
            else:
                existing = {
                    row["name"] for row in conn.execute(f"PRAGMA table_info({table})")
                }
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
                    added_columns[table].add(name)
        case_rows = conn.execute(
            "SELECT id, case_number, status FROM cases ORDER BY id"
        ).fetchall()
        for row in case_rows:
            updates = {}
            if not row["case_number"]:
                updates["case_number"] = (
                    "CASE-DEFAULT" if row["id"] == 1 else f"CASE-{row['id']:06d}"
                )
            if not row["status"]:
                updates["status"] = "open"
            if updates:
                conn.execute(
                    "UPDATE cases SET case_number=?, status=? WHERE id=?",
                    (
                        updates.get("case_number", row["case_number"]),
                        updates.get("status", row["status"]),
                        row["id"]
                    )
                )
        if not any(row["id"] == 1 for row in case_rows):
            conn.execute(
                "INSERT INTO cases(id, case_number, name, description, status, created_at, updated_at) "
                "VALUES (1, 'CASE-DEFAULT', 'Default Investigation', "
                "'Migrated single-workspace evidence', 'open', ?, ?)",
                (now, now)
            )
        for table in ("evidence_files", "audit_log"):
            if "case_id" in added_columns[table]:
                conn.execute(f"UPDATE {table} SET case_id=1")
        if "timestamp_status" in added_columns["records"]:
            from .timestamps import parse_timestamp
            timestamp_rows = conn.execute("SELECT id, timestamp FROM records").fetchall()
            for row in timestamp_rows:
                status = "missing" if not row["timestamp"] else (
                    "valid" if parse_timestamp(row["timestamp"]) else "invalid"
                )
                conn.execute(
                    "UPDATE records SET timestamp_status=? WHERE id=?",
                    (status, row["id"])
                )
        conn.execute("UPDATE evidence_files SET case_id=1 WHERE case_id IS NULL")
        purge_stats, cleanup_paths = _purge_user_data(conn)
        if not conn.execute("SELECT 1 FROM cases WHERE id=1").fetchone():
            conn.execute(
                "INSERT INTO cases(id, case_number, name, description, status, created_at, updated_at) "
                "VALUES (1, 'CASE-DEFAULT', 'Default Investigation', "
                "'Migrated single-workspace evidence', 'open', ?, ?)",
                (now, now)
            )
        conn.executescript(
            "CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence_files(case_id);"
            "CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_files(case_id, sha256);"
            "CREATE INDEX IF NOT EXISTS idx_records_timestamp ON records(timestamp);"
            "CREATE INDEX IF NOT EXISTS idx_records_event_type ON records(event_type);"
            "CREATE INDEX IF NOT EXISTS idx_audit_case_created ON audit_log(case_id, created_at);"
            "CREATE INDEX IF NOT EXISTS idx_cases_user_id ON cases(user_id, id);"
            "CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_log(user_id, created_at);"
            "CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_id ON auth_tokens(user_id);"
            "CREATE INDEX IF NOT EXISTS idx_history_user_case_created "
            "ON investigation_history(user_id, case_id, created_at);"
            "CREATE INDEX IF NOT EXISTS idx_findings_case_created ON investigation_findings(case_id, created_at);"
        )
        conn.execute(
            "INSERT INTO investigation_history"
            "(user_id, case_id, question, answer, mode, citations_json, limitations_json, created_at) "
            "SELECT c.user_id, f.case_id, f.question, f.answer, f.mode, f.citations_json, '[]', f.created_at "
            "FROM investigation_findings f JOIN cases c ON c.id=f.case_id "
            "WHERE NOT EXISTS ("
            "SELECT 1 FROM investigation_history h "
            "WHERE h.case_id=f.case_id AND h.question=f.question "
            "AND h.created_at=f.created_at AND h.answer=f.answer"
            ")"
        )
    _cleanup_purged_files(cleanup_paths)
    return purge_stats


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def audit(
    action: str,
    details: str,
    case_id: int | None = None,
    user_id: int | None = None,
    user_email: str | None = None
):
    if case_id is None and user_id is None:
        case_id = 1
    with connection() as conn:
        if case_id is not None and (user_id is None or user_email is None):
            owner = conn.execute(
                "SELECT c.user_id, u.email FROM cases c "
                "LEFT JOIN users u ON u.id=c.user_id WHERE c.id=?",
                (case_id,)
            ).fetchone()
            if owner:
                if user_id is None:
                    user_id = owner["user_id"]
                if user_email is None:
                    user_email = owner["email"]
        conn.execute(
            "INSERT INTO audit_log(case_id, user_id, user_email, action, details, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (case_id, user_id, user_email, action, details, _now())
        )
