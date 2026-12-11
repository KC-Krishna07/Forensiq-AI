import os
import json
import hashlib
import sqlite3
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator

from .analysis import get_dashboard, get_graph, get_timeline
from .auth import (
    EmailAlreadyRegistered,
    EmailNotVerified,
    InvalidCredentials,
    InvalidVerificationCode,
    VerificationDeliveryError,
    deliver_verification_code,
    get_bearer_credentials,
    get_current_user,
    login_user,
    register_user,
    resend_verification_code,
    revoke_token,
    validate_password_strength,
    verify_user_email,
    user_for_token,
)
from .config import MAX_UPLOAD_BYTES, REPORT_DIR
from .db import audit, connection, init_db
from .ingest import ingest_file, verify_evidence_integrity as check_evidence_integrity
from .parsers import SUPPORTED
from .rag import classify_query, investigate, ollama_status
from .reports import create_report
from .retrieval import hybrid_search, retrieval_status

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="ForensiQ AI API",
    version="1.0.0",
    description="Local-first digital forensic evidence intelligence with hybrid RAG.",
    lifespan=lifespan
)

raw_origins = os.getenv("FORENSIQ_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
allowed_origins = [origin.strip() for origin in raw_origins.split(",") if origin.strip()] or ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


class QueryRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)
    top_k: int = Field(default=8, ge=1, le=20)
    use_ollama: bool = False
    case_id: int | None = Field(default=None, ge=1)


class CaseCreate(BaseModel):
    case_number: str | None = Field(default=None, min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class CaseUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    status: str | None = Field(default=None, min_length=1, max_length=40)


class ReportRequest(BaseModel):
    notes: str = Field(default="", max_length=10000)


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def password_meets_strength_policy(cls, value: str) -> str:
        return validate_password_strength(value)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class EmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class VerifyEmailRequest(EmailRequest):
    code: str = Field(pattern=r"^[0-9]{6}$")


def _resolved_case_id(case_id: int | None, user: dict | None = None) -> int:
    if case_id is not None:
        return case_id
    if user is None:
        return 1
    with connection() as conn:
        row = conn.execute(
            "SELECT id FROM cases WHERE user_id=? ORDER BY id LIMIT 1",
            (user["id"],)
        ).fetchone()
    if not row:
        raise HTTPException(404, "No investigation case exists for this account.")
    return row["id"]


def _require_case(conn, case_id, user: dict | None = None):
    if user is None:
        row = conn.execute("SELECT id FROM cases WHERE id=?", (case_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT id FROM cases WHERE id=? AND user_id=?",
            (case_id, user["id"])
        ).fetchone()
    if not row:
        raise HTTPException(404, "Case not found.")


def _case_id_from_datetime(value, name):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(422, f"{name} must be an ISO 8601 date or timestamp.") from exc
    if len(value) == 10:
        return value
    return parsed.isoformat()


def _validate_date_range(date_from, date_to):
    if not date_from or not date_to:
        return
    start = datetime.fromisoformat(date_from.replace("Z", "+00:00"))
    end = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
    if (start.tzinfo is None) != (end.tzinfo is None):
        raise HTTPException(422, "Date range boundaries must use consistent timezone information.")
    if start.tzinfo is not None:
        start = start.astimezone(timezone.utc)
        end = end.astimezone(timezone.utc)
    if start > end:
        raise HTTPException(422, "date_from must be earlier than or equal to date_to.")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "ForensiQ AI",
        "retrieval": retrieval_status(),
        "ollama": ollama_status(),
        "max_upload_bytes": MAX_UPLOAD_BYTES
    }


@app.post("/api/auth/register", status_code=201)
def auth_register(req: RegisterRequest):
    try:
        user, code = register_user(req.full_name, req.email, req.password)
    except EmailAlreadyRegistered as exc:
        raise HTTPException(409, "An account with this email already exists.") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(
        "user_registered",
        "investigator account created; email verification pending",
        case_id=None,
        user_id=user["id"],
        user_email=user["email"]
    )
    try:
        dev_code = deliver_verification_code(user["email"], user["full_name"], code)
    except VerificationDeliveryError as exc:
        raise HTTPException(503, str(exc)) from exc
    response = {
        "message": "A verification code has been sent to your email address.",
        "email": user["email"],
        "user": user,
    }
    if dev_code is not None:
        response["dev_verification_code"] = dev_code
    return response


@app.post("/api/auth/verify-email")
def auth_verify_email(req: VerifyEmailRequest):
    try:
        token, user = verify_user_email(req.email, req.code)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except InvalidVerificationCode as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(
        "user_email_verified",
        "investigator email verification completed",
        case_id=None,
        user_id=user["id"],
        user_email=user["email"]
    )
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.post("/api/auth/resend-code")
def auth_resend_code(req: EmailRequest):
    try:
        pending = resend_verification_code(req.email)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    response = {
        "message": "If an unverified account exists for this address, a new code has been sent."
    }
    if pending is None:
        return response
    email, code, user_id, full_name = pending
    audit(
        "email_verification_resent",
        "email verification code resent",
        case_id=None,
        user_id=user_id,
        user_email=email
    )
    try:
        dev_code = deliver_verification_code(email, full_name, code)
    except VerificationDeliveryError as exc:
        raise HTTPException(503, str(exc)) from exc
    if dev_code is not None:
        response["dev_verification_code"] = dev_code
    return response


@app.post("/api/auth/login")
def auth_login(req: LoginRequest):
    try:
        token, user = login_user(req.email, req.password)
    except EmailNotVerified as exc:
        raise HTTPException(403, str(exc)) from exc
    except InvalidCredentials as exc:
        raise HTTPException(
            401,
            "Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"}
        ) from exc
    audit(
        "user_login",
        "investigator signed in",
        case_id=None,
        user_id=user["id"],
        user_email=user["email"]
    )
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.get("/api/auth/me")
def auth_me(current_user: dict | None = Depends(get_current_user)):
    if current_user is None:
        raise HTTPException(401, "Authentication required.")
    return current_user


@app.post("/api/auth/logout")
def auth_logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(get_bearer_credentials)
):
    if credentials is None or credentials.scheme.casefold() != "bearer":
        raise HTTPException(
            401,
            "Authentication required.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    user = user_for_token(credentials.credentials)
    if not user or not revoke_token(credentials.credentials):
        raise HTTPException(
            401,
            "Invalid or expired bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    audit(
        "user_logout",
        "investigator signed out",
        case_id=None,
        user_id=user["id"],
        user_email=user["email"]
    )
    return {"status": "logged_out"}


@app.get("/api/cases")
def list_cases(current_user: dict | None = Depends(get_current_user)):
    with connection() as conn:
        if current_user is None:
            scope = ""
            params = ()
        else:
            scope = "WHERE c.user_id=?"
            params = (current_user["id"],)
        rows = conn.execute(
            "SELECT c.id, c.case_number, c.name, c.description, c.status, "
            "c.created_at, c.updated_at, "
            "COUNT(DISTINCT e.id) AS evidence_count, COUNT(r.id) AS record_count "
            "FROM cases c LEFT JOIN evidence_files e ON e.case_id=c.id "
            "LEFT JOIN records r ON r.evidence_file_id=e.id "
            f"{scope} GROUP BY c.id ORDER BY c.id",
            params
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/cases")
def create_case(
    req: CaseCreate,
    current_user: dict | None = Depends(get_current_user)
):
    name = req.name.strip()
    if not name:
        raise HTTPException(422, "Case name cannot be blank.")
    now = datetime.now(timezone.utc).isoformat()
    case_number = (req.case_number or "").strip()
    if req.case_number is not None and not case_number:
        raise HTTPException(422, "Case number cannot be blank.")
    if not case_number:
        case_number = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO cases(case_number, name, description, status, created_at, updated_at, user_id) "
            "VALUES (?, ?, ?, 'open', ?, ?, ?)",
            (
                case_number, name, req.description.strip(), now, now,
                current_user["id"] if current_user else None
            )
        )
        case_id = cursor.lastrowid
    audit(
        "case_created", f"case_id={case_id}; case_number={case_number}",
        case_id, current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return {
        "id": case_id,
        "case_number": case_number,
        "name": name,
        "description": req.description.strip(),
        "status": "open",
        "created_at": now
    }


@app.patch("/api/cases/{case_id}")
def update_case(
    case_id: int,
    req: CaseUpdate,
    current_user: dict | None = Depends(get_current_user)
):
    updates = req.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(422, "Provide at least one case field to update.")
    if "name" in updates:
        if updates["name"] is None or not updates["name"].strip():
            raise HTTPException(422, "Case name cannot be blank.")
        updates["name"] = updates["name"].strip()
    if "description" in updates:
        updates["description"] = (updates["description"] or "").strip()
    if "status" in updates:
        if updates["status"] is None or not updates["status"].strip():
            raise HTTPException(422, "Case status cannot be blank.")
        updates["status"] = updates["status"].strip()
    now = datetime.now(timezone.utc).isoformat()
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        updates["updated_at"] = now
        columns = ", ".join(f"{key}=?" for key in updates)
        conn.execute(
            f"UPDATE cases SET {columns} WHERE id=?",
            (*updates.values(), case_id)
        )
        row = conn.execute(
            "SELECT id, case_number, name, description, status, updated_at "
            "FROM cases WHERE id=?",
            (case_id,)
        ).fetchone()
    audit(
        "case_updated", f"case_id={case_id}; fields={','.join(updates)}",
        case_id, current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return dict(row)


@app.get("/api/cases/{case_id}/findings")
def case_findings(
    case_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    current_user: dict | None = Depends(get_current_user)
):
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        rows = conn.execute(
            "SELECT id, question, answer, mode, citations_json, created_at "
            "FROM investigation_findings WHERE case_id=? ORDER BY id DESC LIMIT ?",
            (case_id, limit)
        ).fetchall()
    return [
        {
            "id": row["id"],
            "question": row["question"],
            "answer": row["answer"],
            "mode": row["mode"],
            "citations": json.loads(row["citations_json"]),
            "created_at": row["created_at"]
        }
        for row in rows
    ]


@app.get("/api/dashboard")
def dashboard(
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    return get_dashboard(case_id)


@app.post("/api/evidence/upload")
async def upload_evidence(
    file: UploadFile = File(...),
    case_id: int | None = Form(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    filename = Path(file.filename or "").name
    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED:
        raise HTTPException(415, f"Unsupported file type. Supported: {', '.join(sorted(SUPPORTED))}")
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    temp_path = None
    total = 0
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
            temp_path = Path(temp.name)
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, f"Evidence file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.")
                temp.write(chunk)
        result = ingest_file(temp_path, original_filename=filename, case_id=case_id)
        result["status"] = result["extraction_status"]
        return result
    except HTTPException:
        raise
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise HTTPException(400, f"Could not import evidence ({type(exc).__name__}).") from exc
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()
        await file.close()


@app.get("/api/evidence")
def list_evidence(
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        rows = conn.execute(
            "SELECT e.id, e.filename, e.sha256, e.file_type, e.size_bytes, e.imported_at, "
            "e.extraction_status, e.extraction_error, COUNT(r.id) AS record_count "
            "FROM evidence_files e LEFT JOIN records r ON r.evidence_file_id=e.id "
            "WHERE e.case_id=? GROUP BY e.id ORDER BY e.id DESC",
            (case_id,)
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/evidence/{evidence_id}/records")
def evidence_records(
    evidence_id: int,
    case_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=500, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        evidence = conn.execute(
            "SELECT id FROM evidence_files WHERE id=? AND case_id=?",
            (evidence_id, case_id)
        ).fetchone()
        if not evidence:
            raise HTTPException(404, "Evidence not found in the selected case.")
        rows = conn.execute(
            "SELECT r.id, r.source_ref, r.record_type, r.event_type, r.content, "
            "r.timestamp, r.timestamp_utc, r.timestamp_status "
            "FROM records r JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? AND e.id=? ORDER BY r.id LIMIT ? OFFSET ?",
            (case_id, evidence_id, limit, offset)
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/search")
def search(
    req: QueryRequest,
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(req.case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    results = hybrid_search(req.question, req.top_k, case_id)
    question_digest = hashlib.sha256(req.question.encode("utf-8")).hexdigest()
    audit(
        "search_query",
        f"question_sha256={question_digest}; retrieved={len(results)}",
        case_id,
        current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return {
        "query_category": classify_query(req.question),
        "retrieval": retrieval_status(),
        "results": results
    }


@app.post("/api/investigate")
def ask(
    req: QueryRequest,
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(req.case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    return investigate(
        req.question,
        req.top_k,
        req.use_ollama,
        case_id,
        current_user["id"] if current_user else None
    )


@app.get("/api/investigate/history")
def investigation_history(
    case_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        if current_user:
            rows = conn.execute(
                "SELECT id, case_id, question, answer, mode, citations_json, "
                "limitations_json, created_at FROM investigation_history "
                "WHERE user_id=? AND case_id=? ORDER BY id DESC LIMIT ?",
                (current_user["id"], case_id, limit)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, case_id, question, answer, mode, citations_json, "
                "limitations_json, created_at FROM investigation_history "
                "WHERE user_id IS NULL AND case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)
            ).fetchall()
    return [
        {
            "id": row["id"],
            "case_id": row["case_id"],
            "question": row["question"],
            "answer": row["answer"],
            "mode": row["mode"],
            "citations": json.loads(row["citations_json"]),
            "limitations": json.loads(row["limitations_json"]),
            "created_at": row["created_at"]
        }
        for row in rows
    ]


@app.delete("/api/investigate/history/{history_id}")
def delete_investigation_history(
    history_id: int,
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    with connection() as conn:
        if current_user:
            row = conn.execute(
                "SELECT case_id, question, created_at FROM investigation_history "
                "WHERE id=? AND user_id=?",
                (history_id, current_user["id"])
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT case_id, question, created_at FROM investigation_history "
                "WHERE id=? AND user_id IS NULL",
                (history_id,)
            ).fetchone()
        if not row or (case_id is not None and case_id != row["case_id"]):
            raise HTTPException(404, "Investigation history entry not found.")
        _require_case(conn, row["case_id"], current_user)
        if current_user:
            conn.execute(
                "DELETE FROM investigation_history WHERE id=? AND user_id=?",
                (history_id, current_user["id"])
            )
        else:
            conn.execute(
                "DELETE FROM investigation_history WHERE id=? AND user_id IS NULL",
                (history_id,)
            )
        conn.execute(
            "DELETE FROM investigation_findings WHERE case_id=? AND question=? AND created_at=?",
            (row["case_id"], row["question"], row["created_at"])
        )
    audit(
        "investigation_history_deleted",
        f"history_id={history_id}",
        row["case_id"],
        current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return {"status": "deleted", "history_id": history_id}


@app.get("/api/timeline")
def timeline(
    case_id: int | None = Query(default=None, ge=1),
    date_from: str | None = None,
    date_to: str | None = None,
    event_type: str | None = None,
    evidence_id: int | None = Query(default=None, ge=1),
    include_undated: bool = False,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    q: str | None = None,
    record_type: str | None = None,
    start: str | None = None,
    end: str | None = None,
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    start_value = start if start is not None else date_from
    end_value = end if end is not None else date_to
    normalized_from = _case_id_from_datetime(
        start_value, "start" if start is not None else "date_from"
    )
    normalized_to = _case_id_from_datetime(
        end_value, "end" if end is not None else "date_to"
    )
    _validate_date_range(normalized_from, normalized_to)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    result = get_timeline(
        case_id, normalized_from, normalized_to, event_type,
        evidence_id, include_undated, limit, offset,
        q=q, record_type=record_type
    )
    audit(
        "timeline_analysis",
        f"records={result['total']}; page_offset={offset}; limit={limit}",
        case_id,
        current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return result


@app.get("/api/graph")
def graph(
    case_id: int | None = Query(default=None, ge=1),
    entity_type: str | None = None,
    kind: str | None = None,
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    result = get_graph(case_id, entity_type, kind)
    audit(
        "relationship_analysis",
        f"nodes={len(result['nodes'])}; edges={len(result['edges'])}; "
        f"kind={kind or entity_type or 'all'}",
        case_id,
        current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return result


@app.get("/api/audit")
def audit_log(
    case_id: int | None = Query(default=None, ge=1),
    action: str | None = None,
    limit: int = Query(default=300, ge=1, le=1000),
    current_user: dict | None = Depends(get_current_user)
):
    with connection() as conn:
        if current_user is None:
            case_id = _resolved_case_id(case_id)
            _require_case(conn, case_id)
            scope = "case_id=?"
            params = [case_id]
        elif case_id is not None:
            _require_case(conn, case_id, current_user)
            scope = "case_id=?"
            params = [case_id]
        else:
            scope = "(user_id=? OR case_id IN (SELECT id FROM cases WHERE user_id=?))"
            params = [current_user["id"], current_user["id"]]
        if action:
            scope += " AND action=?"
            params.append(action)
        params.append(limit)
        rows = conn.execute(
            "SELECT id, case_id, user_id, user_email, action, details, created_at "
            f"FROM audit_log WHERE {scope} ORDER BY id DESC LIMIT ?",
            tuple(params)
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/reports")
def list_reports(
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        rows = conn.execute(
            "SELECT id, filename, generated_at FROM generated_reports WHERE case_id=? ORDER BY id DESC",
            (case_id,)
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/reports/generate")
def generate_report(
    req: ReportRequest | None = None,
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
    path = create_report(case_id, req.notes if req else "")
    return {
        "filename": path.name,
        "download_url": f"/api/reports/download/{path.name}?case_id={case_id}"
    }


@app.get("/api/reports/download/{filename}")
def download_report(
    filename: str,
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    path = (REPORT_DIR / Path(filename).name).resolve()
    if path.parent != REPORT_DIR.resolve() or not path.is_file():
        raise HTTPException(404, "Report not found.")
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        row = conn.execute(
            "SELECT id FROM generated_reports WHERE case_id=? AND filename=?",
            (case_id, path.name)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Report not found in the selected case.")
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.delete("/api/evidence/{evidence_id}")
def delete_evidence(
    evidence_id: int,
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        row = conn.execute(
            "SELECT filename FROM evidence_files WHERE id=? AND case_id=?",
            (evidence_id, case_id)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Evidence not found in the selected case.")
        conn.execute(
            "DELETE FROM records_fts WHERE record_id IN "
            "(SELECT CAST(id AS TEXT) FROM records WHERE evidence_file_id=?)",
            (evidence_id,)
        )
        conn.execute("DELETE FROM records WHERE evidence_file_id=?", (evidence_id,))
        conn.execute("DELETE FROM evidence_files WHERE id=?", (evidence_id,))
    audit(
        "evidence_removed_from_index",
        f"evidence_id={evidence_id}; original_file_retained",
        case_id,
        current_user["id"] if current_user else None,
        current_user["email"] if current_user else None
    )
    return {"status": "removed_from_index", "original_file_retained": True}


@app.post("/api/evidence/{evidence_id}/verify")
def verify_evidence_integrity(
    evidence_id: int,
    case_id: int | None = Query(default=None, ge=1),
    current_user: dict | None = Depends(get_current_user)
):
    case_id = _resolved_case_id(case_id, current_user)
    with connection() as conn:
        _require_case(conn, case_id, current_user)
        row = conn.execute(
            "SELECT id FROM evidence_files WHERE id=? AND case_id=?",
            (evidence_id, case_id)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Evidence not found in the selected case.")
    try:
        return check_evidence_integrity(evidence_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(500, "Stored evidence metadata is invalid.") from exc
    except OSError as exc:
        raise HTTPException(500, "Could not read the preserved evidence file.") from exc
